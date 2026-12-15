#!/usr/bin/env python3

import pathlib
import re
import subprocess
import sys

CASES = [
    ("ac_write", "ac", True, "clr ac"),
    ("ov_write", "ov", True, "clr ov"),
    ("ac_after_ov", "ac", False, "clr ov\nmov a,#0\nda a\nmov 0x91,a"),
    ("ov_after_ac", "ov", False, "clr ac\nmov c,ov\nmov 0x98,c"),
    ("ac_after_mul", "ac", False, "mul ab\nda a\nmov 0x91,a"),
    ("ac_after_div", "ac", False, "div ab\nda a\nmov 0x91,a"),
    ("ov_after_mul", "ov", True, "mul ab"),
    ("ov_after_div", "ov", True, "div ab"),
    ("ac_add", "ac", True, "add a,r7"),
    ("ov_add", "ov", True, "add a,r7"),
    ("ac_addc", "ac", True, "addc a,r7"),
    ("ov_subb", "ov", True, "subb a,r7"),
    ("ac_da", "ac", False, "da a\nmov 0x91,a"),
    ("ac_da_preserved", "ac", False, "da a\nmov c,ac\nmov 0x98,c"),
    ("ov_da_preserved", "ov", False, "da a\nmov c,ov\nmov 0x98,c"),
    ("ac_full_read", "ac", False, "mov a,psw\nmov 0x91,a"),
    ("ov_full_read", "ov", False, "push psw\npop 0x91"),
    ("ac_full_write", "ac", True, "mov psw,#0"),
    ("ov_full_write", "ov", True, "mov psw,#0"),
    ("ac_pop", "ac", True, "pop psw"),
    ("ov_numeric_write", "ov", True, "mov 0xd0,#0"),
    ("ac_cpl", "ac", False, "cpl ac"),
    ("ov_cpl", "ov", False, "cpl ov"),
    ("ac_complement_read", "ac", False, "anl c,/ac\nmov 0x98,c"),
    ("ov_complement_read", "ov", False, "orl c,/psw.2\nmov 0x98,c"),
    ("ac_full_rmw", "ac", False, "anl psw,#0xff"),
    ("ov_full_rmw", "ov", False, "orl psw,#0x00"),
    ("ac_bit_read", "ac", False, "mov c,psw.6\nmov 0x98,c"),
    ("ov_bit_read", "ov", False, "mov c,psw.2\nmov 0x98,c"),
    ("ac_bit_write", "ac", True, "clr psw.6"),
    ("ov_bit_write", "ov", True, "clr psw.2"),
    ("ac_other_bit", "ac", False, "clr psw.2\nda a\nmov 0x91,a"),
    ("ov_other_bit", "ov", False, "clr psw.6\nmov c,ov\nmov 0x98,c"),
    ("ac_numeric_read", "ac", False, "mov c,0xd6\nmov 0x98,c"),
    ("ov_numeric_read", "ov", False, "mov c,0xd2\nmov 0x98,c"),
    ("ac_numeric_psw", "ac", False, "mov a,0xd0\nmov 0x91,a"),
    ("ov_decimal_psw", "ov", False, "mov a,208\nmov 0x91,a"),
    ("ac_symbol_alias", "ac", False, "mov c,_flags_ac\nmov 0x98,c"),
    ("ov_symbol_alias", "ov", False, "mov c,_flags_ov\nmov 0x98,c"),
    ("ac_byte_alias", "ac", False, "mov a,_flags_psw\nmov 0x91,a"),
    ("ov_unknown_alias", "ov", False, "mov c,_unknown_bit\nmov 0x98,c"),
    ("ac_target", "ac", False, "jz 00001$\nmov psw,#0\nsjmp 00002$\n00001$:\nda a\nmov 0x91,a\n00002$:"),
    ("ov_fallthrough", "ov", False, "jz 00001$\nmov c,ov\nmov 0x98,c\n00001$:"),
    ("ov_target", "ov", False, "jz 00001$\nmov psw,#0\nsjmp 00002$\n00001$:\nmov c,ov\nmov 0x98,c\n00002$:"),
    ("ac_both_dead", "ac", True, "jz 00001$\nclr ac\nsjmp 00002$\n00001$:\nadd a,r7\n00002$:"),
    ("ov_jbc", "ov", False, "jbc ov,00001$\n00001$:"),
    ("ac_call", "ac", False, "lcall _unknown_function"),
    ("ov_call", "ov", False, "lcall _unknown_function"),
    ("ac_literal_call", "ac", False, "lcall 0x1234"),
    ("ov_unknown_instruction", "ov", False, ".db 0x00"),
    ("ac_partial_residual", "ac", False, "clr f0\nda a\nmov 0x91,a"),
    ("ov_partial_residual", "ov", False, "clr f1\nmov c,ov\nmov 0x98,c"),
    ("psw_not_dead", "psw", False, "mov psw,#0"),
    ("carry_write", "c", True, "clr c"),
    ("carry_read", "c", False, "mov 0x98,c"),
    ("carry_after_ac", "c", False, "clr ac\nmov 0x98,c"),
    ("carry_after_ov", "c", False, "clr ov\nmov 0x98,c"),
    ("ac_after_carry", "ac", False, "clr c\nda a\nmov 0x91,a"),
    ("ov_after_carry", "ov", False, "clr c\nmov c,ov\nmov 0x98,c"),
    ("a_read_space", "a", False, "mov 0x91,a"),
    ("a_read_tab", "a", False, "mov\t0x91,a"),
    ("a_parity", "a", False, "mov c,p\nmov 0x98,c\nmov a,#0x55"),
    ("a_parity_numeric", "a", False, "mov c,0xd0\nmov 0x98,c\nmov a,#0x55"),
    ("a_parity_alias", "a", False, "mov c,_flags_p\nmov 0x98,c\nmov a,#0x55"),
    ("a_psw_read", "a", False, "push psw\npop 0x91\nmov a,#0x55"),
    ("a_unknown", "a", False, ".db 0x00\nmov a,#0x55"),
    # an inline ret need not follow the calling convention
    ("r6_inline_ret", "r6", False, ""),
]


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "tb/tmp/flags")
    out.mkdir(parents=True, exist_ok=True)
    source = ["__sbit __at (0xd6) flags_ac;", "__sbit __at (0xd2) flags_ov;", "__sbit __at (0xd0) flags_p;", "__sfr __at (0xd0) flags_psw;"]
    rules = []
    for index, (name, flag, _, suffix) in enumerate(CASES, 1):
        probe = f"mov\t0x90,#0x{index:02x}"
        source.append(f"void flags_{name}(void) __naked {{\n__asm\n{probe}\n{suffix}\nmov psw,#0\nret\n__endasm;\n}}")
        rules.append(f"replace {{\n\t{probe}\n}} by {{\n\t; <flags {name}>\n\tmov\t0x90,#0xff\n}} if notUsed('{flag}')\n")
    # a rule spanning inline asm and generated code leaves the call it rewrites
    # without iCode; the callee of the inline call may still read r6
    source.append("unsigned char flags_x;\nvoid flags_call_no_icode(void) {\n__asm\nmov\t0x90,#0xfe\nlcall _unknown_function\n__endasm;\nflags_x = 1;\n}")
    rules.append("replace restart {\n\tlcall\t_unknown_function\n\tmov\t_flags_x,#0x01\n} by {\n\tlcall\t(_unknown_function)\n\tmov\t_flags_x,#1\n}\n")
    rules.append("replace {\n\tmov\t0x90,#0xfe\n} by {\n\t; <flags call_no_icode>\n\tmov\t0x90,#0xff\n} if notUsed('r6')\n")
    cfile, deffile, asmfile = (out / name for name in ("flags.c", "flags.def", "flags.asm"))
    cfile.write_text("\n".join(source) + "\n", encoding="utf-8")
    deffile.write_text("\n".join(rules), encoding="utf-8")
    subprocess.run([compiler, "-mmcs51", "--peep-asm", "--fverbose-asm", "--peep-file", str(deffile), "-S", str(cfile), "-o", str(asmfile)], check=True)
    asm = asmfile.read_text(encoding="utf-8")
    failed = 0
    for index, (name, _, expected, _) in enumerate(CASES, 1):
        match = re.search(rf"^_flags_{name}:\s*\n(.*?)(?=^_flags_\w+:|\Z)", asm, re.M | re.S)
        fired = match is not None and f"<flags {name}>" in match[1]
        kept = match is not None and re.search(rf"mov\s+0x90,\s*#0x{index:02x}\b", match[1]) is not None
        ok = match is not None and fired == expected and (expected or kept)
        print(f"{'PASS' if ok else 'FAIL'} {'FIRE' if expected else 'KEEP'} {name}")
        if not ok:
            print(f"function_found={match is not None} marker_found={fired} probe_retained={kept}")
            print(match[0] if match is not None else asm)
        failed += not ok
    ok = "lcall\t(_unknown_function)" in asm and "<flags call_no_icode>" not in asm
    print(f"{'PASS' if ok else 'FAIL'} KEEP call_no_icode")
    failed += not ok
    print(f"{len(CASES) + 1 - failed}/{len(CASES) + 1} flag checks passed")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
