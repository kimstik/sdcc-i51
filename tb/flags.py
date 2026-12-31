#!/usr/bin/env python3

import os
import pathlib
import re
import subprocess as sp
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


def compile_asm(compiler, out, name, source, rules, *options, track=False):
    cfile, deffile, asmfile = (out / f"{name}.{ext}" for ext in ("c", "def", "asm"))
    cfile.write_text(source, encoding="utf-8")
    deffile.write_text(rules, encoding="utf-8")
    env = os.environ.copy()
    if track:
        env["DEBUG_ICODE_TRACKING"] = "1"
    else:
        env.pop("DEBUG_ICODE_TRACKING", None)
    flags = sp.CREATE_NO_WINDOW | sp.IDLE_PRIORITY_CLASS if sys.platform == "win32" else 0
    sp.run([compiler, "-mmcs51", "--c1mode", "--no-c-code-in-asm", "--fverbose-asm", *options, "--peep-file", str(deffile), "-o", str(asmfile)],
           input=source, text=True, check=True, env=env, creationflags=flags)
    return asmfile.read_text(encoding="utf-8")


def function(asm, name):
    bodies = re.findall(rf"^_flags_{name}:[ \t]*\n(.*?)(?=^_flags_\w+:|^[ \t]+\.area\b|\Z)", asm, re.M | re.S)
    return bodies[0] if len(bodies) == 1 else ""


def probe_rule(name, flag, dest, value):
    return f"replace {{\n\tmov\t{dest},#{value}\n}} by {{\n\t; <flags {name}>\n\tmov\t{dest},#0xff\n}} if notUsed('{flag}')\n"


def inline_checks(compiler, out):
    source = ["__sbit __at (0xd6) flags_ac;", "__sbit __at (0xd2) flags_ov;", "__sbit __at (0xd0) flags_p;", "__sfr __at (0xd0) flags_psw;"]
    rules = []
    for index, (name, flag, _, suffix) in enumerate(CASES, 1):
        value = f"0x{index:02x}"
        probe = f"mov\t0x90,#{value}"
        source.append(f"void flags_{name}(void) __naked {{\n__asm\n{probe}\n{suffix}\nmov psw,#0\nret\n__endasm;\n}}")
        rules.append(probe_rule(name, flag, "0x90", value))
    asm = compile_asm(compiler, out, "flags", "\n".join(source) + "\n", "\n".join(rules), "--peep-asm")
    for index, (name, _, fire, _) in enumerate(CASES, 1):
        body = function(asm, name)
        probes = re.findall(r"^\s*mov\s+0x90,\s*#(0x\w+)\s*$", body, re.M)
        markers = re.findall(r"<flags (\w+)>", body)
        ok = probes == ["0xff" if fire else f"0x{index:02x}"] and markers == ([name] if fire else [])
        print(f"{'PASS' if ok else 'FAIL'} {'FIRE' if fire else 'KEEP'} {name}")
        if not ok:
            print(body or "missing or duplicate function")
        yield ok


# DEBUG_ICODE_TRACKING reports transitions, not a tag for every instruction.
# Check the active tag at the call itself, not elsewhere in the function.
def check_call(asm, name, mode, expected, provenance, result, marker="call_r6"):
    body = function(asm, name)
    state = None
    calls = []
    code = []
    for line in body.splitlines():
        if line == "; iCode lost":
            state = "lost"
        elif re.fullmatch(r"; block = \d+, seq = \d+", line):
            state = "live"
        op = " ".join(line.partition(";")[0].split())
        if op.startswith("lcall "):
            calls.append(state)
        if op and not op.endswith("$:") and " = " not in op:
            code.append(op)
    markers = re.findall(r"<flags (\w+)>", body)
    ok = code == expected and calls == [provenance] and markers == ([marker] if result == "FIRE" else [])
    print(f"{'PASS' if ok else 'FAIL'} {result} {name} ({mode})")
    if not ok:
        print(f"expected={expected}, expected iCode={provenance}, got={calls}, markers={markers}")
        print(body or "missing or duplicate function")
    return ok


# Respell both surrounding literals, defeating reassociation from either end of
# the replacement without changing the call. Respelling only the last literal
# leaves the call its iCode.
def call_rule(target, first="#90"):
    return f"""replace restart {{
    mov _flags_x,#0x5a
    lcall\t{target}
    mov _flags_x,#0x01
}} by {{
    mov _flags_x,{first}
    lcall\t{target}
    mov _flags_x,#1
}}
"""


# An unresolved inline target vetoes even this equal-size rewrite. Give the
# same rule a local target to prove the input actually matches the rule.
LOCAL_TARGET = "sjmp resume\n_unknown_function:\nmov _flags_x,r6\nret\nresume:\n"


def layout_check(compiler, out, name, mode, rule, applied, provenance, lead=True, track=True):
    stub = LOCAL_TARGET if name.startswith("local") else ""
    first, last = applied or ("#0x5a", "#0x01")
    setup = "mov _flags_x,#0x5a\n" if lead else ""
    source = f"""unsigned char flags_x;
void flags_{name}(void) {{
__asm
{stub}mov\t0x90,#0xfe
{setup}lcall _unknown_function
__endasm;
flags_x = 1;
}}
"""
    asm = compile_asm(compiler, out, f"{name}_{mode}", source, rule + probe_rule("layout", "r6", "0x90", "0xfe"), "--peep-asm", track=track)
    expected = stub.split("\n")[:-1] + ["mov 0x90,#0xfe"] + [f"mov _flags_x,{first}"] * lead + ["lcall _unknown_function", f"mov _flags_x,{last}", "ret"]
    return check_call(asm, name, mode, expected, provenance if track else None, "ALLOW" if applied else "VETO")


def layout_checks(compiler, out):
    rule = call_rule("_unknown_function")
    yield layout_check(compiler, out, "missing_target", "layout", rule, None, "live")
    yield layout_check(compiler, out, "local_target", "layout", rule, ("#90", "#1"), "lost")


# The second caller's final assignment prevents the setup rule from matching there.
CALL_SOURCE = """unsigned char flags_x;
__sfr __at(0x90) probe;
extern void %(target)s(void);
void flags_call_no_icode(void) { probe = 0xfe; flags_x = 0x5a; %(target)s(); flags_x = 1; }
void flags_call_has_icode(void) { probe = 0xfe; flags_x = 0x5a; %(target)s(); flags_x = 2; }
"""
MODES = (("opt", ()), ("asm", ("--peep-asm",)), ("size", ("--opt-code-size",)), ("speed", ("--opt-code-speed",)))
APPLIED = ["mov _probe,#0xfe", "mov _flags_x,#90", "mov _flags_x,#1"]
WITHHELD = ["mov _probe,#0xff", "mov _flags_x,#0x5a", "mov _flags_x,#0x01"]


def call_pair(compiler, out, tag, target, options=(), extra="", module="", track=True, result="KEEP", code=APPLIED, provenance="lost"):
    rules = extra + call_rule("_" + target) + probe_rule("call_r6", "r6", "_probe", "0xfe")
    asm = compile_asm(compiler, out, "calls_" + tag, CALL_SOURCE % {"target": target} + module, rules, *options, track=track)
    call = f"lcall _{target}"
    yield check_call(asm, "call_no_icode", tag, [*code[:2], call, code[2], "ret"], provenance if track else None, result)
    yield check_call(asm, "call_has_icode", tag, ["mov _probe,#0xff", "mov _flags_x,#0x5a", call, "mov _flags_x,#0x02", "ret"], "live" if track else None, "FIRE")


# A rule may emit a call only to a proven label. The label of the caller itself
# needs no other function, so the rewrite survives with tracking enabled.
def call_modes(compiler, out, prefix, target, **expected):
    extra = (pathlib.Path(__file__).resolve().parents[1] / "peep_mcs51.def").read_text(encoding="utf-8")
    for mode, options in MODES:
        # SDCC takes one --peep-file. Run the supplementary rules before the probes.
        for suffix, rules in (("", ""), ("_extra", extra + "\n")):
            yield from call_pair(compiler, out, prefix + mode + suffix, target, options, rules, **expected)


def call_checks(compiler, out):
    yield from call_modes(compiler, out, "", "flags_call_no_icode")


# The original rule. Its target is an expression, not a plain symbol.
EXPRESSION_RULE = """replace restart {
    lcall\t_unknown_function
    mov\t_flags_x,#0x01
} by {
    lcall\t(_unknown_function)
    mov\t_flags_x,#1
}
"""
# No call in the rule: only the layout can veto it.
DATA_RULE = "replace restart {\n\tmov _flags_x,#0x5a\n} by {\n\tmov _flags_x,#90\n}\n"


def control_checks(compiler, out):
    for track in (True, False):
        tag = "" if track else "_untracked"
        for name, local in (("missing_target", False), ("local_target", True)):
            yield layout_check(compiler, out, name, "expression" + tag, EXPRESSION_RULE, None, "live", lead=False, track=track)
            yield layout_check(compiler, out, name, "data" + tag, DATA_RULE, ("#90", "#0x01") if local else None, "live", track=track)
            if not track:
                yield layout_check(compiler, out, name, "layout" + tag, call_rule("_unknown_function"), ("#90", "#1") if local else None, None, track=False)
    # An external callee is checked against the whole module after the last function.
    # Tracking prints the lists immediately and cannot use such a proof.
    yield from call_modes(compiler, out, "extern_", "unknown_function", track=False)
    yield from call_modes(compiler, out, "extern_tracked_", "unknown_function", result="FIRE", code=WITHHELD, provenance="live")
    # The same rewrite with a label or an assignment of the callee in a later function.
    yield from call_pair(compiler, out, "defined", "flags_callee", module="void flags_callee(void) { flags_x = 3; }\n", track=False)
    for tag, statement, code in (("label", "_unknown_function:", APPLIED), ("assigned", "_unknown_function = 0x1234", ["mov _probe,#0xfe", *WITHHELD[1:]])):
        yield from call_pair(compiler, out, tag, "unknown_function", module=f"void flags_other(void) __naked {{\n__asm\n{statement}\nret\n__endasm;\n}}\n", track=False, code=code)
    # An external rewrite also ends the bank proof needed for r6. B has no bank,
    # so here only the lost iCode separates KEEP from FIRE.
    target = "flags_call_no_icode"
    for tag, first, provenance, result in (("b_live", "#0x5a", "live", "FIRE"), ("b_lost", "#90", "lost", "KEEP")):
        rules = call_rule("_" + target, first) + probe_rule("call_b", "b", "_probe", "0xfe")
        asm = compile_asm(compiler, out, "calls_" + tag, CALL_SOURCE % {"target": target}, rules, track=True)
        expected = [f"mov _probe,{'#0xff' if result == 'FIRE' else '#0xfe'}", f"mov _flags_x,{first}", f"lcall _{target}", "mov _flags_x,#1", "ret"]
        yield check_call(asm, target.removeprefix("flags_"), tag, expected, provenance, result, "call_b")


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "tb/tmp/flags")
    out.mkdir(parents=True, exist_ok=True)
    checks = [*inline_checks(compiler, out), *layout_checks(compiler, out), *call_checks(compiler, out)]
    controls = [*control_checks(compiler, out)]
    print(f"{sum(checks)}/{len(checks)} flag checks, {sum(controls)}/{len(controls)} controls passed")
    return not all(checks + controls)


if __name__ == "__main__":
    sys.exit(main())
