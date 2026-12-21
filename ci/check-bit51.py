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
    'direct': '''__bit flag;
volatile _Bool sink;
void foo(unsigned char n) { _Bool p = n > 10; sink = flag & p; }
''',
    'carry': '''extern __bit ready(void);
volatile _Bool sink;
void bar(_Bool p) { sink = ready() & p; }
''',
}


def inspect(folder, variant):
    fixed = variant in ('genAnd', 'both')
    optimized = variant in ('bit51', 'both')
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
    # bit51 alone moves p out of direct memory, bypassing the faulty DIR path.
    assert ('anl c,_flag' in asm['direct']) == (fixed or optimized)
    assert ('anl c,acc.0' in asm['direct']) != (fixed or optimized)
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
        subprocess.run([exe, '-mmcs51', '--std-c11', '-S', name + '.c'], cwd=folder, env=env, check=True)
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
    for v in ('baseline', 'genAnd', 'bit51', 'both'):
        run(Path(sys.argv[1]), v)
