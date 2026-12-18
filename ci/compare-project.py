"""Compare a public project's independent baseline and patched build outputs."""

from collections import Counter
from difflib import diff_bytes, unified_diff
import json
import os
from pathlib import Path
import re
import stat
import sys


VARIANTS = ("baseline", "patched")
AREA = re.compile(rb"A[ \t]+CSEG[ \t]+size[ \t]+([0-9A-Fa-f]+)(?:[ \t]|$)")
REL_HEADER = re.compile(rb"([XDQ])[HL][234]?")
RADIX = {b"X": 16, b"D": 10, b"Q": 8}


def cseg(data):
    """Return the CSEG byte count; the SDAS header identifies the radix."""
    lines = data.splitlines()
    if not lines or not (header := REL_HEADER.fullmatch(lines[0])) or not any(line.startswith(b"A ") for line in lines):
        raise ValueError("invalid SDAS .rel")
    records = [line for line in lines if line.split()[:2] == [b"A", b"CSEG"]]
    if not records:
        return None
    if len(records) != 1 or not (match := AREA.match(records[0])):
        raise ValueError("invalid or duplicate CSEG record")
    return int(match[1], RADIX[header[1]])


def asm_lines(data):
    # Ignore standalone comments only. Keep directives, labels, operands and quoted semicolons.
    return [line for raw in data.splitlines() if (line := raw.strip()) and not line.startswith(b';')]


def vector_sites(lines):
    # Count potential dispatch sites, not optimizer hits or proof of eligibility.
    ops = [b' '.join(line.split()).replace(b', ', b',') for line in lines]
    return sum(op == b'jmp @a+dptr' and ops[i - 9:i].count(b'movc a,@a+pc') == 2
               and i + 2 < len(ops) and ops[i + 1].endswith(b':') and ops[i + 2].startswith(b'.db ')
               for i, op in enumerate(ops) if i >= 9)


def is_type(path, predicate):
    try:
        return predicate(path.lstat().st_mode)
    except FileNotFoundError:
        return False


def collect(work, results, variant):
    """Never follow symlinks or read special files from a sandbox output."""
    product = work / variant / "out"
    issues = []
    statuses = {}
    modules = {}
    exit_code = int((results / f"{variant}.exit").read_text())
    if exit_code:
        issues.append(f"sandbox exited {exit_code}")
    if not is_type(product, stat.S_ISDIR):
        return statuses, modules, issues + ["missing or invalid output directory"]

    status_file = product / "status.tsv"
    if not is_type(status_file, stat.S_ISREG):
        issues.append("missing or invalid status.tsv")
    else:
        status_data = status_file.read_bytes()
        (results / f"{variant}.status.tsv").write_bytes(status_data)
        for line in status_data.decode("utf-8", errors="surrogateescape").split("\n"):
            if not line:
                continue
            try:
                kind, label, code = line.split("\t")
                key = kind, label
                number = int(code)
                if kind not in {"unit", "step"} or not label or "\r" in label or key in statuses or not 0 <= number <= 255:
                    raise ValueError
                statuses[key] = number
            except ValueError:
                issues.append("invalid or duplicate recipe status row")
        if not statuses:
            issues.append("no recipe command recorded")

    root = product / "modules"
    if not is_type(root, stat.S_ISDIR):
        return statuses, modules, issues + ["missing or invalid modules directory"]
    destination = results / "raw" / variant
    for directory, dirs, files in os.walk(root, followlinks=False):
        folder = Path(directory)
        dirs[:] = sorted(name for name in dirs if is_type(folder / name, stat.S_ISDIR))
        for name in sorted(files):
            source = folder / name
            if source.suffix not in {".rel", ".asm"}:
                continue
            relative = source.relative_to(root)
            if not is_type(source, stat.S_ISREG) or any(c in relative.as_posix() for c in ":\t\r\n"):
                issues.append(f"rejected output: {relative.as_posix()}")
                continue
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
            module = relative.with_suffix("").as_posix()
            modules.setdefault(module, {})[target.suffix] = target
    return statuses, modules, issues


def compare(project, work, results):
    base, patched = (collect(work, results, variant) for variant in VARIANTS)
    base_status, base_files, base_issues = base
    patched_status, patched_files, patched_issues = patched
    commands = []
    counts = Counter()
    for kind, label in sorted(base_status.keys() | patched_status.keys()):
        left = base_status.get((kind, label))
        right = patched_status.get((kind, label))
        baseline_failure = left not in {0, None}
        patched_failure = right not in {0, None}
        counts["baseline_failures"] += baseline_failure
        counts["patched_failures"] += patched_failure
        counts["new_failures"] += patched_failure and not baseline_failure
        counts["new_unrun_commands"] += right is None
        counts["baseline_unrun_commands"] += left is None
        commands.append({"kind": kind, "name": label, "baseline": left, "patched": right})

    modules = []
    units = {label for kind, label in base_status.keys() | patched_status.keys() if kind == "unit"}
    counts["baseline_no_outputs"] = int(not base_files)
    counts["patched_no_outputs"] = int(not patched_files)
    for name in sorted(base_files.keys() | patched_files.keys() | units):
        asm_source = project == "sigrok_fx2lafw" and (work / "source" / (name + ".a51")).is_file()
        sides = []
        for variant, files, statuses in zip(VARIANTS, (base_files, patched_files), (base_status, patched_status)):
            outputs = files.get(name, {})
            size = None
            issues = []
            if ".rel" not in outputs:
                issues.append("missing .rel")
            else:
                try:
                    size = cseg(outputs[".rel"].read_bytes())
                    if size is None and not asm_source:
                        issues.append("missing CSEG")
                except ValueError as exc:
                    issues.append(str(exc))
            if ".asm" not in outputs and not asm_source:
                issues.append("missing .asm")
            elif ".asm" in outputs and not outputs[".asm"].stat().st_size:
                issues.append("empty .asm")
            if "missing .rel" in issues or "missing .asm" in issues or "empty .asm" in issues:
                counts[f"{variant}_missing_outputs"] += 1
            if issues and statuses.get(("unit", name), 0) == 0:
                counts[f"{variant}_unexpected_outputs"] += 1
            sides.append({"cseg": size, "files": sorted(outputs), "issues": issues})

        left, right = sides
        delta = None
        both_compiled = all(statuses.get(("unit", name), 0) == 0 for statuses in (base_status, patched_status))
        if both_compiled and not left["issues"] and not right["issues"] and None not in (left["cseg"], right["cseg"]):
            delta = right["cseg"] - left["cseg"]
            counts["measured_modules"] += 1
            counts["paired_delta_bytes"] += delta
            counts["growth_modules"] += delta > 0
            counts["shrink_modules"] += delta < 0
        counts["lost_outputs"] += bool(right["issues"] and not left["issues"])
        changed = {"asm_without_comment_lines": None}
        for ext in (".rel", ".asm"):
            left_path = base_files.get(name, {}).get(ext)
            right_path = patched_files.get(name, {}).get(ext)
            changed[ext] = None
            if left_path and right_path:
                a, b = left_path.read_bytes(), right_path.read_bytes()
                changed[ext] = a != b
                if ext == '.asm' and delta is not None:
                    before, after = asm_lines(a), asm_lines(b)
                    changed['asm_without_comment_lines'] = before != after
                    counts['changed_asm_without_comment_lines'] += before != after
                    left['possible_pc_vectors'] = vector_sites(before)
                    right['possible_pc_vectors'] = vector_sites(after)
                    counts['baseline_possible_pc_vectors'] += left['possible_pc_vectors']
                    counts['patched_possible_pc_vectors'] += right['possible_pc_vectors']
                if a != b:
                    counts[f"changed_{ext[1:]}"] += 1
                    output = results / "diffs" / (name + ext + ".diff")
                    output.parent.mkdir(parents=True, exist_ok=True)
                    label = os.fsencode(name + ext)
                    with output.open("wb") as stream:
                        stream.writelines(diff_bytes(unified_diff, a.splitlines(keepends=True), b.splitlines(keepends=True),
                                                     b"baseline/" + label, b"patched/" + label))
        modules.append({"name": name, "handwritten_asm": asm_source, "baseline": left, "patched": right,
                        "delta": delta, "changed": changed})

    counts["baseline_infrastructure_issues"] = len(base_issues)
    counts["patched_infrastructure_issues"] = len(patched_issues)
    fatal = bool(base_issues or patched_issues or not counts["measured_modules"] or
                 counts["new_failures"] or counts["new_unrun_commands"] or counts["lost_outputs"] or
                 counts["baseline_unexpected_outputs"] or counts["patched_unexpected_outputs"] or
                 # A failed make can skip unknown modules in both variants; do not treat it as a complete pair.
                 any(command["kind"] == "step" and (command["baseline"] != 0 or command["patched"] != 0)
                     for command in commands))
    report = {"project": project, "failed": fatal, "counts": dict(counts),
              "baseline_infrastructure_issues": base_issues, "patched_infrastructure_issues": patched_issues,
              "commands": commands, "modules": modules}
    (results / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    # Only trusted labels and numbers go to the Actions log; filenames remain in the artifact.
    print(project + ": " + ", ".join(f"{key}={value}" for key, value in sorted(counts.items())))
    return int(fatal)


if __name__ == "__main__":
    sys.exit(compare(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])))
