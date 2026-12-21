"""Check positive and negative controls on the installed mcs51 toolchains."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

SOURCES = {
    'cost': '''volatile unsigned char sink;
extern void foo(void); extern void bar(void);
void local(unsigned char n) { _Bool p=n; sink = n; if (p) sink=11; }
void across(unsigned char n) { _Bool p=n>10; foo(); bar(); if(p) sink=1; }
''',
    # Reduced from https://github.com/DeqingSun/ch55xduino/blob/c9f9a2a6516255284064a9dd248670545f25a322/ch55xduino/ch55x/cores/ch55xduino/USBCDC.c#L109-L114
    'join': '''extern __xdata unsigned char state;
_Bool foo(void) { __data _Bool result = 0; if (state > 0) result = 1; return result; }
''',
    'pressure': '''volatile long long out;
void f(long long n) { _Bool neg = n < 0; out = n; if (neg) out = -n; }
''',
    'direct': '''__bit flag;
volatile _Bool sink;
void foo(unsigned char n) { _Bool p = n > 10; sink = flag & p; }
''',
    'mixed': '''volatile unsigned char x, y;
volatile _Bool sink;
void foo(unsigned char n) { _Bool p = n > 10; sink = (__bit)(x < y) & p; }
''',
    'carry': '''extern __bit ready(void);
volatile _Bool sink;
void bar(_Bool p) { sink = ready() & p; }
''',
}


def areas(rel):
    assert rel.startswith('XH3\n')
    sizes = {name: int(size, 16) for name, size in re.findall(r'^A (\w+) size ([0-9a-fA-F]+) ', rel, re.M)}
    assert sizes['CSEG'] > 0
    return {k: sizes.get(k, 0) for k in ('DSEG', 'OSEG', 'BSEG', 'ISEG', 'XSEG', 'CSEG')}


def check_pressure(rel):
    # Keep the 8-byte input in registers rather than spilling it to make room for neg.
    sizes = areas(rel)
    print('large pressure:', sizes)
    assert sizes['DSEG'] == sizes['BSEG'] == sizes['ISEG'] == 0
    assert sizes['OSEG'] <= 1 and sizes['XSEG'] == 16 and sizes['CSEG'] <= 147


def check_libraries(root):
    # A spill in either helper can break the link even if the caller is unchanged.
    for model in ('large', 'huge'):
        for module in ('_divslonglong', '_modslonglong'):
            for variant in ('baseline', 'genAnd', 'bit51', 'both'):
                tools = root / variant
                lib = tools / 'share/sdcc/lib' / ('mcs51-' + model) / 'mcs51.lib'
                obj = subprocess.check_output([tools / 'bin/sdar', 'p', lib, module + '.rel'], text=True)
                assert f'\nM {module}\n' in obj
                sizes = areas(obj)
                print(model, module, variant, sizes)
                if variant == 'baseline':
                    expected = sizes
                else:
                    assert sizes == expected, (model, module, variant, expected, sizes)


def inspect(folder, variant):
    fixed = variant in ('genAnd', 'both')
    optimized = variant in ('bit51', 'both')
    check_pressure((folder / 'pressure.rel').read_text())
    join = areas((folder / 'join.rel').read_text())
    assert (join['CSEG'], join['OSEG']) == ((13, 0) if optimized else (16, 1)), join
    rel = (folder / 'cost.rel').read_text()
    total = int(re.search(r'^A CSEG size (\w+)', rel, re.M)[1], 16)
    offset = int(re.search(r'^S _across Def([0-9a-fA-F]+)$', rel, re.M)[1], 16)
    assert re.search(r'^S _local Def0+$', rel, re.M)
    assert (offset, total - offset) == (15 if optimized else 19, 24)
    asm = {k: re.sub(r'[ \t]+', ' ', (folder / (k + '.asm')).read_text()) for k in SOURCES}
    local, across = asm['cost'].split('\n_across:')
    local = local.split('\n_local:')[1]
    assert ('mov _local_p_' in local) == ('mov a,_local_p_' in local) == (not optimized)
    assert 'lcall _foo' in across and 'lcall _bar' in across and 'push ' not in across
    # A flag consumed by AND must keep its allocation. Only genAnd fixes the named bit.
    assert ('anl c,_flag' in asm['direct']) == fixed
    assert ('anl c,acc.0' in asm['direct']) != fixed
    assert 'anl c,acc.0' in asm['mixed'] and 'anl c,c' not in asm['mixed']
    assert ('anl c,c' in asm['carry']) != fixed
    assert ('anl c,acc.0' in asm['carry']) == fixed
    print(variant, 'local:', offset, 'across:', total - offset, 'genAnd fixed:', fixed)


def run(root, variant):
    tools = root / variant
    tools.mkdir()
    subprocess.run(['tar', '-C', tools, '-xzf', root / 'toolchains' / (variant + '.tar.gz')], check=True)
    folder = root / 'controls' / variant
    folder.mkdir(parents=True)
    exe = tools / 'bin/sdcc'
    print(variant, hashlib.sha256(exe.read_bytes()).hexdigest())
    env = dict(os.environ, SDCC_HOME=str(tools), PATH=str(tools / 'bin') + ':' + os.environ['PATH'])
    for name, source in SOURCES.items():
        (folder / (name + '.c')).write_text(source)
        model = '--model-large' if name == 'pressure' else '--model-small'
        subprocess.run([exe, '-mmcs51', model, '--std-c11', '-S', name + '.c'], cwd=folder, env=env, check=True)
        result = subprocess.run([tools / 'bin/sdas8051', '-plosgff', name + '.asm'], cwd=folder,
                                env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        (folder / (name + '.log')).write_text(result.stdout)
        if name == 'carry' and variant in ('baseline', 'bit51'):
            assert result.returncode != 0 and 'Invalid Addressing Mode' in result.stdout, result.stdout
        else:
            result.check_returncode()
    inspect(folder, variant)


if __name__ == '__main__':
    if not __debug__:
        sys.exit('Assertions must be enabled')
    root = Path(sys.argv[1])
    for v in ('baseline', 'genAnd', 'bit51', 'both'):
        run(root, v)
    check_libraries(root)
