"""Strict HML STC12 TIM_calculateValue control. Exit 0: exact hit, 1: unchanged, 2: invalid."""
import argparse
import json
from hashlib import sha256
from pathlib import Path

# IOsetting/HML_FwLib_STC12 aa3d1c3e2b2f328d81d15ac92f1347536c2a3c47, r17573, model-small.
# Pin the normalized 92-line baseline, including guard, four LJMP entries and all consumers.
BASE_ASM = 'e3a790c7ecf358e70ff5d437d8bbe0bcbe48f907ef69284783bce6660ed98c94'
# The 143 bytes include the relocated DPTR and all four LJMP destinations.
BASE_REL = 'f36080d56b9b10738fee3d1bae0a0c45e0ea84f06043cb29d6a0791ff9d08327'
START, END = '_TIM_calculateValue', '_TIM_cmd'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def body(path):
    lines = [' '.join(s.partition(';')[0].split()).replace(', ', ',')
             for s in path.read_text(encoding='utf-8', errors='replace').splitlines()]
    require(lines.count(START + ':') == lines.count(END + ':') == 1, 'missing or ambiguous ASM boundaries')
    return [s for s in lines[lines.index(START + ':') + 1:lines.index(END + ':')] if s]


def number(raw):
    return int.from_bytes(raw, 'big')


def function(path):
    # SDAS XH3 only. Expand T/R pairs to one token per emitted byte, retaining relocations.
    lines = path.read_text(encoding='ascii').splitlines()
    require(lines[0] == 'XH3' and 'M tim' in lines, 'expected XH3 module tim')
    areas, symbols, starts = [], [], {}
    for i, line in enumerate(lines):
        fields = line.split()
        if fields[0] == 'T':
            break
        if fields[0] == 'A':
            areas.append(fields[1])
        if fields[0] == 'S':
            _, name, value = fields
            symbols.append(name)
            if areas and areas[-1] == 'CSEG' and value.startswith('Def'):
                require(name not in starts, 'duplicate CSEG symbol')
                starts[name] = int(value[3:], 16)
    require(areas.count('CSEG') == 1 and starts[START] == 0 and
            min(v for k, v in starts.items() if k != START) == starts[END], 'unexpected REL boundaries')
    code = []
    for j in range(i, len(lines), 2):
        t, r = lines[j:j+2]
        require(t.startswith('T ') and r.startswith('R '), 'expected T/R pair')
        text, reloc = bytes.fromhex(t[2:]), bytes.fromhex(r[2:])
        require(len(text) >= 3 and len(reloc) >= 4 and reloc[:2] == b'\0\0', 'bad record header')
        if areas[number(reloc[2:4])] != 'CSEG':
            continue
        addr = number(text[:3])
        require(addr == len(code), 'noncontiguous function data')
        if addr == starts[END]:
            return code
        p, q = 3, 4
        while q < len(reloc):
            # F1 21/23: three-byte addend, one output byte. 00/02: two-byte word.
            narrow = reloc[q] == 0xf1
            q += narrow
            mode, pos, hi, lo = reloc[q:q+4]
            q += 4
            require(mode in ((0x21, 0x23) if narrow else (0, 2)), 'unsupported relocation')
            name = (symbols if mode & 2 else areas)[hi * 256 + lo]
            end = pos + (3 if narrow else 2)
            require(p <= pos and end <= len(text), 'bad relocation bounds')
            code.extend(text[p:pos])
            value = number(text[pos:end])
            if name == 'CSEG':
                value -= len(code)  # Compare the table and case targets relative to each operand.
            code.append((mode, name, value))
            if not narrow:
                code.append(None)
            p = end
        code.extend(text[p:])
    raise ValueError('missing next function in REL')


def compare(before, after):
    asm, obj = body(before[0]), function(before[1])
    new_asm, new_obj = body(after[0]), function(after[1])
    require(sha256('\n'.join(asm).encode()).hexdigest() == BASE_ASM, 'not the pinned baseline ASM')
    tokens = json.dumps(obj, separators=(',', ':')).encode()
    require(sha256(tokens).hexdigest() == BASE_REL, 'not the pinned baseline REL function')
    a = asm.index('lcall ___divulong') + 3
    b = obj.index((2, '___divulong', 0)) + 6  # Relocated word, then MOV R2,DPL and MOV R3,DPH.
    require(asm[a:a+2] == ['mov r6,b', 'mov r7,a'] and obj[b:b+3] == [0xae, 0xf0, 0xff],
            'wrong division result copies')
    if asm == new_asm and obj == new_obj:
        print('UNCHANGED TIM_calculateValue: 143 -> 143 bytes; positive control missed')
        return 1
    require(new_asm == asm[:a] + asm[a+2:], 'expected only MOV R6,B and MOV R7,A removed after division')
    require(new_obj == obj[:b] + obj[b+3:], 'expected only AE F0 FF removed, with adjusted relocations')
    print(f'HIT TIM_calculateValue: {len(obj)} -> {len(new_obj)} bytes; removed AE F0 FF at +0x{b:x}')
    return 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for side in ('baseline', 'candidate'):
        parser.add_argument(side, nargs=2, type=Path, metavar=(side + '.asm', side + '.rel'))
    args = parser.parse_args()
    try:
        raise SystemExit(compare(args.baseline, args.candidate))
    except (OSError, ValueError, KeyError, IndexError) as exc:
        parser.error(str(exc))
