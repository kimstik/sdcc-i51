#!/usr/bin/env python3
"""Compare benchmark images on the same simulated 12T 8052, not board scores.

Usage: speed.py BEFORE AFTER INCLUDE LIB UCSIM OUT [CACHE [CASE ...]]
Use '-' for a new download. Cache is verified before use. No upstream scripts run.
"""

import csv
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run import MAIN, SOURCES, STDC, build, fetch, run, ucsim_command
from bench import coremark, dhrystone, embench, stdcbench


HARNESS = '''
#ifdef STDCBENCH
void tick(void) __interrupt (5);
#endif
unsigned char bench(void);
void start_time(void) { __asm nop __endasm; }
void stop_time(void) { __asm nop __endasm; }
''' + MAIN.replace('check()', 'bench()')


def simulate(sim, out, name, iterations):
    linkmap = (out / 'check.map').read_text()

    def address(symbol):
        addr, = re.findall(r'^C:\s+([0-9A-Fa-f]+)\s+' + symbol + r'\b', linkmap, re.M)
        return int(addr, 16)

    stops = [address('_start_time'), address('_stop_time'), address('__sdcc_program_startup') + 3]
    if len(set(stops)) != 3:
        raise ValueError('timing markers merged')
    commands = ''.join(f'break 0x{pc:x}\n' for pc in stops) + 'run\nrun\nrun\nstate\ndump xram 0xfff0 0xffff 16\nquit\n'
    command = ucsim_command(sim, '-X', '12M')
    output = run(command, out, commands)
    (out / 'check.sim').write_text(output, encoding='utf-8')
    pcs = re.findall(r'^Stop at 0x([0-9a-fA-F]+): .*Breakpoint', output, re.M)
    periods = re.findall(r'^Simulated (\d+) ticks', output, re.M)
    if [int(pc, 16) for pc in pcs] != stops or len(periods) != 3 or not int(periods[1]):
        raise ValueError('missing or out-of-order timing markers')
    ram, = re.findall(r'^0xfff0 +((?:[0-9a-f]{2} +){5})', output, re.M)
    data = bytes.fromhex(ram)
    if data[0] != 0xa5:
        raise ValueError('verification failed')
    ticks = int(periods[1])
    peak, = re.findall(r'Most value of stack pointer= 0x([0-9a-fA-F]+)', output)
    peak = int(peak, 16)
    if peak > 255 or 'Stack overflow' in output:
        raise ValueError('8052 stack overflow')
    if name == 'wikisort':
        embench.check_sorts(command, out, run)
    if name == 'stdcbench':
        score = int.from_bytes(data[1:], 'little')
        if ticks < 8 * 12000000 or score == 0:
            raise ValueError('invalid C90BASE timer or score')
        return ticks, peak, score
    return ticks, peak, round(iterations * 1000000 / ticks, 7)


def summarize(report, summary):
    reference = os.environ.get('CORPUS_REFERENCE', 'Before')
    print(f'### {reference} → fully patched SDCC (8052)\n', file=summary)
    print('Positive tick and ROM deltas are regressions. For timed C90BASE, higher scores are better.\n', file=summary)
    print('| Workload | Ticks Δ or C90BASE | ROM Δ (bytes) | Peak SP |\n|---|---:|---:|---:|', file=summary)
    with report.open(newline='', encoding='utf-8') as source:
        rows = csv.DictReader(source)
        for before, after in zip(rows, rows, strict=True):
            name = before['case']
            if before['result'] != 'PASS' or after['result'] != 'PASS':
                failed = ', '.join(row['toolchain'] for row in (before, after) if row['result'] != 'PASS')
                print(f'| {name} | **FAIL: {failed}** | — | — |', file=summary)
                continue
            if name == 'stdcbench':
                time = f"score {before['C90BASE_score']} → {after['C90BASE_score']}"
            else:
                delta = int(after['ticks']) - int(before['ticks'])
                time = f"{delta:+,} ({delta / int(before['ticks']):+.3%})" if delta else '0'
            rom = int(after['rom']) - int(before['rom'])
            print(f"| {name} | {time} | {rom:+d} | {before['peak_sp']} → {after['peak_sp']} |", file=summary)


def main(before, after, include, lib, sim, out, cache='-', *cases):
    before, after, include, lib, sim, out = (Path(p).resolve() for p in (before, after, include, lib, sim, out))
    out.mkdir(parents=True)
    compilers = {'before': before, 'after': after}
    if before.read_bytes() == after.read_bytes():
        raise SystemExit('identical compiler binaries')
    for side, cc in compilers.items():
        print(side, hashlib.sha256(cc.read_bytes()).hexdigest(), run([cc, '--version'], out).splitlines()[0])
    recipes = {'dhrystone': dhrystone, 'coremark': coremark, 'stdcbench': stdcbench,
               **{name: embench for name in embench.NAMES}}
    cases = cases or tuple(recipes)
    if len(set(cases)) != len(cases) or not set(cases) <= recipes.keys():
        raise SystemExit('unknown or duplicate benchmark')
    manifest = {}
    for name in cases:
        manifest.update({'stdcbench.tar.gz': SOURCES['stdcbench.tar.gz']} if name == 'stdcbench' else recipes[name].SOURCES)
    inputs = out / 'inputs' if cache == '-' else Path(cache).resolve()
    fetch(inputs, cache == '-', manifest)
    failures = []
    with (out / 'speed.csv').open('w', newline='', encoding='utf-8') as report:
        writer = csv.writer(report)
        writer.writerow(['case', 'toolchain', 'result', 'cseg', 'rom', 'ticks', 'peak_sp', 'iterations', 'per_sec_per_MHz', 'C90BASE_score'])
        for name in cases:
            args = [name] if name in embench.NAMES else [STDC] if name == 'stdcbench' else []
            model, files, flags, iterations = recipes[name].prepare(inputs, *args)
            for side, cc in compilers.items():
                directory = out / side / name
                row = [name, side]
                try:
                    harness = ('#define STDCBENCH\n' if name == 'stdcbench' else '') + HARNESS
                    sizes = build(cc, include, lib, directory, model, files, harness, flags)
                    mem = (directory / 'check.mem').read_text()
                    rom, = re.findall(r'^ +ROM/EPROM/FLASH\s+0x\w+\s+0x\w+\s+(\d+)\s+\d+', mem, re.M)
                    ticks, peak, score = simulate(sim, directory, name, iterations)
                    row += ['PASS', sum(sizes.values()), int(rom), ticks, peak, iterations, score if iterations else '', '' if iterations else score]
                except (subprocess.SubprocessError, ValueError) as error:
                    failures.append((name, side))
                    row += [str(error), '', '', '', '', '', '', '']
                print(*row, flush=True)
                writer.writerow(row)
                report.flush()
    if 'GITHUB_STEP_SUMMARY' in os.environ:
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
            summarize(out / 'speed.csv', summary)
    if failures:
        raise SystemExit(f'{len(failures)} failed benchmark images: {failures}')


if __name__ == '__main__':
    main(*sys.argv[1:])
