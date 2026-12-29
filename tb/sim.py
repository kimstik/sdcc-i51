#!/usr/bin/env python3

# Build a C program without the standard library and run it in uCsim.
# The program returns from main; run() gives the internal RAM at that point.

import pathlib
import re
import shutil
import subprocess

# The library start-up code also clears and initializes memory; the tests need neither.
STARTUP = """
void sim_startup(void) __naked { __asm
	.area GSINIT0 (CODE)
__mcs51_genRAMCLEAR::
__mcs51_genXINIT::
__mcs51_genXRAMCLEAR::
__sdcc_gsinit_startup::
	mov	sp,#__start__stack - 1
	.area CSEG (CODE)
__endasm; }
"""


def simulator(compiler):
    top = pathlib.Path(compiler).resolve().parent.parent
    for candidate in (top / 'sim/ucsim/src/sims/s51.src/ucsim_51', top / 'bin/ucsim_51', shutil.which('ucsim_51'), shutil.which('s51')):
        if candidate and (pathlib.Path(candidate).exists() or pathlib.Path(str(candidate) + '.exe').exists()):
            return str(candidate)
    raise SystemExit('uCsim for mcs51 not found')


def run(compiler, out, name, source, flags=()):
    out.mkdir(parents=True, exist_ok=True)
    cfile, ihx = out / f'{name}.c', out / f'{name}.ihx'
    cfile.write_text(source + STARTUP, encoding='utf-8')
    ihx.unlink(missing_ok=True)
    subprocess.run([compiler, '-mmcs51', '--nostdlib', *flags, str(cfile), '-o', str(ihx)], check=True)
    start = re.search(r'^C:\s+([0-9A-F]+)\s+__sdcc_program_startup\b', (out / f'{name}.map').read_text(encoding='utf-8'), re.M)
    # Break on the SJMP after the startup call to main.
    call_size = 2 if '--acall-ajmp' in flags else 3
    commands = f'break 0x{int(start[1], 16) + call_size:x}\nrun\ndump iram 0 0xff 16\nquit\n'
    # uCsim does not take a path with a drive letter
    sim = subprocess.run([simulator(compiler), '-t', '8052', ihx.name], cwd=out, input=commands, capture_output=True, text=True, timeout=60)
    (out / f'{name}.sim').write_text(sim.stdout, encoding='utf-8')
    if not re.search(r'^\d+ words read', sim.stdout, re.M) or 'Breakpoint' not in sim.stdout:
        raise SystemExit(f'{name}: program not loaded or did not return from main')
    iram = {}
    for address, data in re.findall(r'^0x([0-9a-f]+) +((?:[0-9a-f]{2} ){16})', sim.stdout, re.M):
        for i, byte in enumerate(data.split()):
            iram[int(address, 16) + i] = int(byte, 16)
    return iram
