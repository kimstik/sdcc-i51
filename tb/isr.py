#!/usr/bin/env python3

import pathlib
import re
import subprocess
import sys

CASES = [
    ("ac_clear", "isr_ac = 0;", True, r"clr\s+_isr_ac\b"),
    ("ac_set", "isr_ac = 1;", True, r"setb\s+_isr_ac\b"),
    ("ov_clear", "isr_ov = 0;", True, r"clr\s+_isr_ov\b"),
    ("ov_set", "isr_ov = 1;", True, r"setb\s+_isr_ov\b"),
    ("f0_clear", "isr_f0 = 0;", True, r"clr\s+_isr_f0\b"),
    ("f0_set", "isr_f0 = 1;", True, r"setb\s+_isr_f0\b"),
    ("f1_clear", "isr_f1 = 0;", True, r"clr\s+_isr_f1\b"),
    ("f1_set", "isr_f1 = 1;", True, r"setb\s+_isr_f1\b"),
    ("carry_clear", "isr_cy = 0;", True, r"clr\s+_isr_cy\b"),
    ("psw_write", "isr_psw = 0;", True, r"mov\s+_isr_psw,\s*#0x00\b"),
    ("psw_rmw", "isr_psw |= 0x20;", True, r"orl\s+_isr_psw,\s*#0x20\b"),
    ("empty", "", False, None),
    ("other_bit", "isr_bit = 0;", False, r"clr\s+_isr_bit\b"),
    ("other_byte", "isr_byte = 0;", False, r"mov\s+_isr_byte,\s*#0x00\b"),
    ("acc_only", "isr_byte = ~isr_input;", False, r"xrl\s+a,\s*_isr_input\b"),
]


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "tb/tmp/isr")
    out.mkdir(parents=True, exist_ok=True)
    source = [
        "__sbit __at (0xd6) isr_ac;", "__sbit __at (0xd2) isr_ov;",
        "__sbit __at (0xd5) isr_f0;", "__sbit __at (0xd1) isr_f1;",
        "__sbit __at (0xd7) isr_cy;", "__sfr __at (0xd0) isr_psw;",
        "__sbit __at (0x90) isr_bit;", "__sfr __at (0x91) isr_byte;", "__sfr __at (0x92) isr_input;",
    ]
    for index, (name, body, _, _) in enumerate(CASES):
        source.append(f"void isr_{name}(void) __interrupt({index}) {{ {body} }}")
    cfile = out / "isr.c"
    cfile.write_text("\n".join(source) + "\n", encoding="utf-8")
    failed = 0
    for mode, options in (("default", []), ("fixed", ["--fixed-regbank"])):
        asmfile = out / f"isr-{mode}.asm"
        subprocess.run([compiler, "-mmcs51", *options, "-S", str(cfile), "-o", str(asmfile)], check=True)
        asm = asmfile.read_text(encoding="utf-8")
        for name, _, expected, operation in CASES:
            match = re.search(rf"^_isr_{name}:\s*\n(.*?)(?=^_isr_\w+:|\Z)", asm, re.M | re.S)
            body = match[1] if match is not None else ""
            pushes = list(re.finditer(r"^\s*push\s+0xd0\s*$", body, re.M))
            pops = list(re.finditer(r"^\s*pop\s+0xd0\s*$", body, re.M))
            reti = re.search(r"^\s*reti\s*$", body, re.M)
            write = re.search(operation, body) if operation is not None else None
            saved = len(pushes) == len(pops) == 1 and write is not None and reti is not None and pushes[0].start() < write.start() < pops[0].start() < reti.start()
            omitted = not pushes and not pops
            ok = match is not None and reti is not None and (operation is None or write is not None) and (saved if expected else omitted)
            print(f"{'PASS' if ok else 'FAIL'} {mode} {'SAVE' if expected else 'OMIT'} {name}")
            if not ok:
                print(match[0] if match is not None else asm)
            failed += not ok
    total = 2 * len(CASES)
    print(f"{total - failed}/{total} ISR checks passed")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
