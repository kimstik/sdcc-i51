"""Check the exact optimization on r17573, independently of corpus coverage."""
import difflib
import os
from pathlib import Path
import re
import subprocess
import sys


NAMES = ('vector_dead', 'vector_live', 'jump_dead', 'jump_live')
COPY = 'mov r7,dph'


def read_output(stem):
    rel = stem.with_suffix('.rel').read_text()
    size, = re.findall(r'^A CSEG size ([0-9A-Fa-f]+) ', rel, re.M)
    starts = []
    for name in NAMES:
        offset, = re.findall(rf'^S _{name} Def([0-9A-Fa-f]+)\s*$', rel, re.M)
        starts.append(int(offset, 16))
    starts.append(int(size, 16))
    sizes = tuple(b - a for a, b in zip(starts, starts[1:]))
    if starts[0] or min(sizes) <= 0:
        raise ValueError(f'{stem}: unexpected CSEG layout {starts}')
    asm = stem.with_suffix('.asm').read_text()
    lines = [' '.join(line.partition(';')[0].split()).replace(', ', ',')
             for line in asm.splitlines()]
    start = [lines.index(f'_{name}:') for name in NAMES] + [len(lines)]
    bodies = [[line for line in lines[a:b] if line] for a, b in zip(start, start[1:])]
    return sizes, bodies


def expected_body(old, remove):
    if not remove:
        return old
    # Rule 303 exposes the adjacent pair to upstream 177.g. Both forms
    # leave A and R6 equal to DPL, and the pair still takes three bytes.
    i = old.index(COPY)
    if old[i-1:i+2] != ['mov r6,dpl', COPY, 'mov a,r6']:
        raise ValueError('Unexpected high-byte copy context')
    return old[:i-1] + ['mov a,dpl', 'mov r6,a'] + old[i+2:]


def compare(before, after, reader, *, optimize=True):
    sizes, bodies = before
    new_sizes, new_bodies = after
    print(f'reader={reader}: {sizes} -> {new_sizes}, CSEG {sum(sizes)} -> {sum(new_sizes)}')
    if reader == 'first' and sizes != (78, 79, 67, 68):
        raise ValueError('Baseline changed; inspect the fixture before accepting the delta')
    for i, (name, old, new) in enumerate(zip(NAMES, bodies, new_bodies)):
        if old.count(COPY) != 1 or old.count('mov dpl,r7') != int(name.endswith('_live')):
            raise ValueError(f'{name}: missing baseline copy or wrong consumer')
        if old.count('jmp @a+dptr') != 1:
            raise ValueError(f'{name}: missing computed jump')
        if i < 2:
            entries = [line.split()[1] for line in old if line.startswith('.db ')]
            if (old.count('movc a,@a+pc') != 2 or len(entries) != 16
                    or entries[8:] != [label + '>>8' for label in entries[:8]]):
                raise ValueError(f'{name}: not a paired PC-relative vector')
            if reader == 'shared' and entries[3] != entries[4]:
                raise ValueError(f'{name}: expected slots 3 and 4 to share a target')
            if reader == 'taken' and name == 'vector_dead':
                branch, _ = [line.split()[1] for line in old if line.startswith('jc ')]
                at = old.index(branch + ':')
                if old[at - 1] != 'ret' or old[at + 1:at + 3] != ['mov a,r6', 'add a,#0xff - 0x07']:
                    raise ValueError('Expected taken edge into the switch guard')
            if name == 'vector_live':
                if reader == 'default':
                    target, = [line.split()[1] for line in old if line.startswith('jc ')]
                    if target in entries:
                        raise ValueError('Default branch must bypass the table')
                else:
                    target = entries[7 if reader == 'last' else 0]
                label = target + ':'
                if old[old.index(label) + 1] != 'mov dpl,r7':
                    raise ValueError(f'{name}: expected reader at {label}')
        else:
            start = old.index('jmp @a+dptr') + 2  # skip the table label
            if sum(line.startswith('sjmp ') for line in old[start:start + 7]) != 7:
                raise ValueError(f'{name}: expected seven short jumps')
        remove = optimize and name == 'vector_dead'
        expected = expected_body(old, remove)
        if new != expected:
            diff = difflib.unified_diff(expected, new, 'expected', 'actual', lineterm='')
            raise ValueError(name + '\n' + '\n'.join(diff))
        if sizes[i] - new_sizes[i] != (2 if remove else 0):
            raise ValueError(f'{name}: unexpected byte delta')


def check_boundary(root, baseline, patched):
    # Keep the saved high byte live only at the furthest target. The distant
    # default may need a long jump, so don't assume a particular guard here.
    for count, mode in ((125, 'pc'), (126, 'dptr')):
        source = root / f'boundary{count}.c'
        cases = ''.join(f'case {i}: return {(17 * i + 13) % 251};\n' for i in range(count - 1))
        source.write_text('extern unsigned int sample(void);\n'
                          'unsigned char boundary(void) { unsigned int n = sample();\n'
                          'switch ((unsigned char)n) {\n' + cases +
                          f'case {count - 1}: return (unsigned char)(n >> 8);\n'
                          'default: return 251; } }\n')
        outputs = []
        for variant, compiler in [('baseline', baseline), ('patched', patched)]:
            dest = root / source.stem / variant
            dest.mkdir(parents=True)
            subprocess.run([compiler, '-mmcs51', '-c', str(source), '-o', 'boundary.rel'],
                           cwd=dest, check=True)
            asm = (dest / 'boundary.asm').read_text()
            lines = [line.partition(';')[0].strip() for line in asm.splitlines()]
            code = '\n'.join(line for line in lines if line)
            entries = re.findall(r'^\.db\s+(\d+\$)(>>8)?$', code, re.M)
            if (len(entries) != 2 * count or any(high for _, high in entries[:count])
                    or entries[count:] != [(label, '>>8') for label, _ in entries[:count]]
                    or len(re.findall(rf'^movc\s+a,\s*@a\+{mode}$', code, re.M)) != 2):
                raise ValueError(f'{variant}: expected {count} paired entries via {mode}')
            last = re.escape(entries[count - 1][0])
            if not re.search(rf'^{last}:\nmov\s+dpl,\s*r7$', code, re.M) or not re.search(
                    r'^mov\s+r7,\s*dph$', code, re.M):
                raise ValueError(f'{variant}: missing high-byte dependency in slot {count - 1}')
            outputs.append(code)
        if outputs[0] != outputs[1]:
            raise ValueError(f'Changed live switch at {count} slots')
        print(f'{count} slots via {mode}: last reader preserved')


def check_regression(root, baseline, patched):
    # Use the patch's actual regression source for both compilers. Its runtime
    # assertions alone cannot distinguish a correct optimization from a no-op.
    tree = root.parent / 'patched'
    reg = tree / 'support/regression'
    source = reg / 'tests/mcs51-switch-liveness.c'
    names = ('vectorDead', 'vectorFirst', 'vectorLast', 'vectorDefault', 'vectorTaken')
    outputs = []
    for variant, compiler in [('baseline', baseline), ('patched', patched)]:
        dest = root / 'regression' / variant
        dest.mkdir(parents=True)
        subprocess.run([compiler, '-mmcs51', '--model-small', '--fverbose-asm', '--less-pedantic',
                        '-DNO_VARARGS', '-I' + str(reg / 'fwk/include'), '-S', str(source),
                        '-o', 'switch.asm'], cwd=dest, check=True)
        lines = [' '.join(line.split()).replace(', ', ',')
                 for line in (dest / 'switch.asm').read_text().splitlines()
                 if line.strip() and not line.lstrip().startswith(';')]
        starts = [lines.index(f'_{name}:') for name in (*names, 'testSwitchLiveness')]
        outputs.append([lines[a:b] for a, b in zip(starts, starts[1:])])
    for name, old, new in zip(names, *outputs):
        dead = name in ('vectorDead', 'vectorTaken')
        if (old.count(COPY) != 1 or old.count('mov dpl,r7') != int(not dead)
                or old.count('jmp @a+dptr') != 1 or old.count('movc a,@a+pc') != 2
                or sum(line.startswith('jc ') for line in old) != 1 + (name == 'vectorTaken')):
            raise ValueError(f'{name}: regression fixture no longer exercises the expected paths')
        expected = expected_body(old, dead)
        if new != expected:
            raise ValueError(name + '\n' + '\n'.join(difflib.unified_diff(expected, new, lineterm='')))
        print(f'{name}: {COPY} {"removed" if dead else "preserved"}')


def main(baseline, patched):
    root = Path(os.environ['RUNNER_TEMP']) / 'dispatch'
    source = Path(__file__).with_name('dispatch.c').resolve()
    root.mkdir(parents=True, exist_ok=True)
    rules = root / 'noop.def'
    rules.write_text('// No extra rewrites: only exercise the --peep-file guard.\n')
    for case, flags, optimize in [
        ('first', [], True), ('last', ['-DLAST_READ'], True),
        ('default', ['-DDEFAULT_READ'], True),
        ('taken', ['-DTAKEN'], True), ('shared', ['-DSHARED'], True),
        ('peep-asm', ['--peep-asm'], False),
        ('peep-file', ['--peep-file', str(rules)], False),
    ]:
        print(f'Checking {case}', flush=True)
        outputs = []
        for variant, compiler in [('baseline', baseline), ('patched', patched)]:
            dest = root / case / variant
            dest.mkdir(parents=True)
            subprocess.run([compiler, '-mmcs51', '-c', *flags, str(source), '-o', 'dispatch.rel'],
                           cwd=dest, check=True)
            outputs.append(read_output(dest / 'dispatch'))
        compare(*outputs, case if optimize else 'first', optimize=optimize)
    check_boundary(root, baseline, patched)
    check_regression(root, baseline, patched)


if __name__ == '__main__':
    main(*sys.argv[1:])
