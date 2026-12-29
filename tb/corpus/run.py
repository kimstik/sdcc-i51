#!/usr/bin/env python3
"""Compare the same MCS51 kernels with two compilers and a shared runtime.

Usage: run.py BEFORE AFTER INCLUDE LIB UCSIM OUT [INPUTS]
LIB contains mcs51-small and mcs51-large. INPUTS is a verified-on-read
source cache. Without it, fetch pinned upstream files into OUT/inputs.
No upstream build scripts, scores, hardware timing or binary redistribution.
"""

import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile


RAW = 'https://raw.githubusercontent.com/'
JAY = RAW + 'jaydcarlson/microcontroller-test-code/43ec3a900dcdf5d9a487fa897a7daf4dfbd72fe7/N76E003/projects/'
CORE = RAW + 'eembc/coremark/96a71e474305e2ba177bcc5427a46f5429582bc8/'
STDC = '91d8ca0d73d8e44b1565ff32785f136e41fde5b8'
SDCC = RAW + 'svn2github/sdcc/3e5ca2cb95256d7f5475d840ca5d458d17b13abd/sdcc/device/lib/'
SOURCES = {
    # Jay Carlson, MIT. Only the application kernels, not vendor BSPs.
    'biquad.c': (JAY + 'biquad/biquad.c', '16a7847d9465b91fbf95486c86e948848badb668b3b0d5e2ecd5b81bfe8062ce'),
    'dmx.c': (JAY + 'dmx/dmx.c', '0c566bec5a4e64793b7c3bf1732bb909cf41274ec587fe8f581e6e702ee9e62f'),
    # MIT, LSweetSour and Serge Zaitsev respectively.
    'keypadlib.c': (RAW + 'yappy2000d/Keypad-Scan/fc480fdcd6066384b4677bc3d2464fe2aaa12dee/keypadlib.c',
                    '3c37a8ae7c5d8ed828c32e3c9ad9d8ea32cd9e3e5df09f6892887bbe83d7b358'),
    'jsmn.h': (RAW + 'zserge/jsmn/25647e692c7906b96ffd2b05ca54c097948e879c/jsmn.h',
               'c04533e9181e1e33baceb0f55ac449b05145bb936e8c68cc77dfe0d8277514fb'),
    # CoreMark, Apache-2.0. Isolate the number parser, not the timed benchmark.
    'core_state.c': (CORE + 'core_state.c', 'f4b84bb0a3452c45a4daa664ab502bfdccbd31cb57d93e9ac490c60937717a4e'),
    'coremark.h': (CORE + 'coremark.h', '47c007642880608648eb69ff37b74c232440af1aae3e0e26deebb5db0a715497'),
    # stdcbench 0.8, GPL-2.0-or-later. Upstream provenance in the mirror's PROVENANCE file.
    'stdcbench.tar.gz': ('https://codeload.github.com/llvm-z80/stdcbench/tar.gz/' + STDC, '93ce4f371876864291f7bd7b550c5de1a12b243b103a6b425612934bef395c4f'),
    # SDCC r4735, LGPL-2.0-or-later.
    '_divulong.c': (SDCC + '_divulong.c', '8e7acf59a00a24cab96fb3b00e2e4175ca5c2cde1727a75323ad9b64d9bd814b'),
    '_mullong.c': (SDCC + '_mullong.c', 'baed3b8cfe11e3d79574310983aef426e6b070fafe6a321bbee01dbd6ab34c6c'),
}


FLAGS = subprocess.CREATE_NO_WINDOW | subprocess.IDLE_PRIORITY_CLASS if os.name == 'nt' else 0


def verify(name, data, digest):
    if hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit(f'{name}: SHA-256 mismatch')


def fetch(cache, download, manifest):
    if download:
        cache.mkdir()
    for name, (url, digest) in manifest.items():
        path = cache / name
        if download:
            subprocess.run(['curl', '-fsSL', '--max-time', '45', '--retry', '6', '--retry-max-time', '120',
                            '--max-filesize', '6000000', '--proto', '=https', '--proto-redir', '=https',
                            '-o', path, url], check=True, creationflags=FLAGS)
        verify(name, path.read_bytes(), digest)
        print(digest, name, url, flush=True)


def legacy(cache):
    # Keep the license headers and reproduce the two testbench.tar.gz members byte for byte.
    div = (cache / '_divulong.c').read_bytes().splitlines(keepends=True)
    mul = (cache / '_mullong.c').read_bytes().splitlines(keepends=True)
    divulong = b''.join(div[:24] + div[323:352]).replace(b'BOOL c;', b'unsigned char c;')
    mullong = b''.join(mul[:25] + mul[623:627] + [b'\n'] + mul[637:643] + [b'\n', mul[650].replace(b'#  define', b'#define')]
                       + mul[654:673] + [b'\n'] + mul[701:726] + [b'\n'])
    verify('sdcc-divulong.c', divulong, 'c00c522c432fac576e53c31216da8c939013b37d2c41cf941e2c3a3eff1727c0')
    verify('sdcc-mullong.c', mullong, 'b29dee5fae6fd780d91fce4a29b9261ae5ce0458c0f47654f066b046e73ef20e')
    return {'sdcc-divulong.c': divulong, 'sdcc-mullong.c': mullong}


def sources(cache, download):
    fetch(cache, download, SOURCES)
    routines = legacy(cache)

    def read(name):
        return (cache / name).read_text(encoding='utf-8')

    # Execute one block; define modulo-2^16 arithmetic instead of signed overflow.
    code = read('biquad.c').split('#include <stdint.h>')[1].split('P00 = 0;')[0]
    code = code.replace('int16_t', 'uint16_t').replace('xdata ', '__xdata ').replace('void main()', 'void filter(void)')
    code = code.replace('= -', '= (uint16_t)-')
    code = code[:code.index('P00_PushPull_Mode')] + code[code.index('for(i=0;'):] + '}\n'
    yield 'biquad', 'small', {'filter.c': '#include <stdint.h>\n' + code}

    # Inject UART events by calling the ISR body. Reserve the start code plus 512 slots.
    code = read('dmx.c').split('#include <SFR_Macro.h>')[1].split('void main()')[0]
    code = code.replace('xdata uint8_t buffer[512]', '__xdata uint8_t buffer[513]').replace(' interrupt 4', '')
    ports = 'volatile unsigned char SBUF, TH1, CKDIV, PWM0L, PWM1L, PWM2L;\nvolatile __bit P00, RI, SM0, LOAD;\n'
    yield 'dmx', 'small', {'receiver.c': '#include <stdint.h>\n#include <stdbool.h>\n' + ports + code}

    # Keep both writes to the 8051 port, supply the two sensed pin values.
    code = read('keypadlib.c').replace('switch (KEY_PORT)', 'switch (KEY_PORT & pins)')
    yield 'keypad', 'small', {'keypadlib.c': 'volatile unsigned char pins;\n' + code}
    # SDCC emits non-global symbols for jsmn's explicitly extern function definitions.
    header = read('jsmn.h').replace('#define JSMN_API extern', '#define JSMN_API')
    yield 'json', 'large', {'jsmn.h': header, 'jsmn.c': '#include "jsmn.h"\n'}

    header = read('coremark.h').split('typedef enum CORE_STATE')[1].split('} core_state_e;')[0]
    code = read('core_state.c')
    yield 'fsm', 'large', {'states.h': 'typedef enum CORE_STATE' + header + '} core_state_e;\n',
                           'states.c': '#include "states.h"\ntypedef unsigned char ee_u8; typedef unsigned long ee_u32;\n' +
                                       code[code.index('static ee_u8\nee_isdigit(ee_u8 c)\n{'):]}

    with tarfile.open(cache / 'stdcbench.tar.gz') as archive:
        def std(name):
            return archive.extractfile('stdcbench-' + STDC + '/' + name).read().decode()

        headers = {'stdcbench.h': std('stdcbench.h'), 'portme.h': std('examples/portme.h.SDCC-C8051')}
        yield 'sprites', 'large', {**headers, 'c90base-isort.c': std('c90base-isort.c')}
        yield 'matrix', 'large', {**headers, 'c90base-immul.c': std('c90base-immul.c')}
        files = {name: std(name) for name in ('c90base-huffman.h', 'c90base-huffman_tree.c', 'c90base-data.c',
                 'c90base-compression.c', 'c90base-huffman-recursive.c', 'c90base-huffman-iterative.c')}
        # Only the recursive entry needs automatic stack frames. Initialize the first discarded bit buffer.
        signature = 'cvu_get_huffman_recursive(struct cvu_huffman_state *state)'
        for name in ('c90base-huffman.h', 'c90base-huffman-recursive.c'):
            files[name] = files[name].replace(signature, signature + ' __reentrant')
        files['c90base-compression.c'] = files['c90base-compression.c'].replace('state->bit = 8;', 'state->buffer = 0; state->bit = 8;')
        yield 'huffman', 'large', {**headers, **files}

    # Reduced from z88dk-mktime.c. Keep each store in its own CSEG measurement.
    yield 'mktime', 'small', {
        'year.c': 'volatile unsigned long out;\nvoid foo(int x) { out = (x - 70) * 365UL; }\n',
        'hour.c': 'extern volatile unsigned long out;\nvoid bar(const int *x) { out = *x * 3600UL; }\n',
    }

    yield 'legacy', 'small', routines


# The harness is a separate object, never part of the kernel's CSEG count.
MAIN = """
volatile __xdata __at (0xfff0) unsigned char result;
void main(void)
{
    result = 0;
    if (check())
        result = 0xa5;
}
"""


def run(command, directory, commands=None, timeout=120):
    return subprocess.run(command, cwd=directory, input=commands, text=True, check=True, timeout=timeout,
                          stdout=subprocess.PIPE, creationflags=FLAGS).stdout


def ucsim_command(simulator, *options):
    # Echoed input chunks can prefix a dump row or a breakpoint in piped output.
    return [simulator, '-D', 'hideecho', '-t', '8052', *options, 'check.ihx']


def build(compiler, include, lib, out, model, files, harness, flags=()):
    out.mkdir(parents=True)
    for filename, code in files.items():
        if Path(filename).name != filename or filename == 'check.c':
            raise ValueError(filename)
        if isinstance(code, bytes):
            (out / filename).write_bytes(code)  # Preserve verified line endings on Windows.
        else:
            (out / filename).write_text(code, encoding='utf-8')
    (out / 'check.c').write_text(harness, encoding='utf-8')
    options = [] if '--opt-code-speed' in flags else ['--std-c11', '--opt-code-size']
    sdcc = [compiler, '-mmcs51', '--model-' + model, *options, *flags]
    runtime = lib / ('mcs51-' + model + ('-stack-auto' if '--stack-auto' in flags else ''))
    if not (runtime / 'libsdcc.lib').is_file():
        raise ValueError(f'missing runtime: {runtime}')
    objects = []
    sizes = {}
    for src in ['check.c', *(f for f in files if f.endswith('.c'))]:
        run([*sdcc, '--nostdinc', '-I', include, '-I', include / 'mcs51', '-c', src], out, timeout=600)
        obj = Path(src).with_suffix('.rel')
        objects.append(obj)
        if src != 'check.c':
            size, = re.findall(r'^A CSEG size ([0-9A-Fa-f]+) ', (out / obj).read_text(), re.M)
            sizes[obj.name] = int(size, 16)
    run([*sdcc, '--nostdlib', '-L', runtime, '-llibsdcc', '-llibsdccf', '-llibc', '-llibm',
         *objects, '-o', 'check.ihx'], out)
    return sizes


def measure(compiler, include, lib, simulator, out, name, model, files):
    harness = Path(__file__).with_name(name + '.c').read_text(encoding='utf-8')
    sizes = build(compiler, include, lib, out, model, files, harness + MAIN)
    for obj, size in sizes.items():
        if not size and obj not in ('c90base-data.rel', 'c90base-huffman_tree.rel'):
            raise SystemExit(f'{obj}: empty CSEG')
    # As in tb/sim.py, break immediately after the startup call to main.
    start, = re.findall(r'^C:\s+([0-9A-Fa-f]+)\s+__sdcc_program_startup\b', (out / 'check.map').read_text(), re.M)
    stop = int(start, 16) + 3
    commands = f'break 0x{stop:x}\nrun\ndump xram 0xfff0 0xffff 16\nquit\n'
    output = run(ucsim_command(simulator), out, commands)
    (out / 'check.sim').write_text(output, encoding='utf-8')
    if not (re.search(r'^[1-9]\d* words read', output, re.M) and
            re.search(rf'^Stop at 0x0*{stop:x}: .*Breakpoint', output, re.M) and
            re.findall(r'^0xfff0 +([0-9a-f]{2}) ', output, re.M) == ['a5']):
        raise SystemExit(f'{out}: missing completion or incorrect result, see check.sim')
    mem = (out / 'check.mem').read_text()
    # The stack base may include holes. Count occupied non-stack bytes in the linker grid.
    grid = re.findall(r'^0x[0-9a-f]+:\|((?:.\|){16})$', mem, re.M)
    if len(grid) != 16:
        raise SystemExit(f'{name}: missing 8052 IRAM layout')
    iram = sum(cell not in ' S' for row in grid for cell in row[::2])
    xram, = re.findall(r'^ +EXTERNAL RAM\s+(?:0x\w+\s+0x\w+\s+)?(\d+)\s+\d+', mem, re.M)
    return sizes, iram, int(xram)


def main(before, after, include, lib, simulator, out, cache=None):
    out.mkdir(parents=True)
    hashes = [hashlib.sha256(cc.read_bytes()).hexdigest() for cc in (before, after)]
    if hashes[0] == hashes[1]:
        raise SystemExit('identical compiler binaries')
    for compiler, digest in zip((before, after), hashes):
        print(digest, run([compiler, '--version'], out).splitlines()[0])
    print('CSEG: kernel objects only. Static IRAM/XRAM: linked image including checks and register banks, excluding stack and absolute result byte.')
    rows = ['case,model,object,before_cseg,after_cseg,before_iram,after_iram,before_xram,after_xram']
    completed = set()
    for name, model, files in sources(cache or out / 'inputs', cache is None):
        print(name, model, flush=True)
        a, b = [measure(cc, include, lib, simulator, out / variant / name, name, model, files)
                for cc, variant in ((before, 'before'), (after, 'after'))]
        if a[0].keys() != b[0].keys() or not a[0]:
            raise SystemExit(f'{name}: mismatched objects')
        for obj in a[0]:
            rows.append(f'{name},{model},{obj},{a[0][obj]},{b[0][obj]},{a[1]},{b[1]},{a[2]},{b[2]}')
            print(rows[-1])
        completed.add(name)
    if len(completed) != 10 or completed != {src.stem for src in Path(__file__).parent.glob('*.c')}:
        raise SystemExit('incomplete case list')
    (out / 'sizes.csv').write_text('\n'.join(rows) + '\n', encoding='utf-8')
    print(f'{len(completed)} cases passed on both compilers')


if __name__ == '__main__':
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
