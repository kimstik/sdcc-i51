#!/bin/bash
# check.sh - Verify peephole testbench results
# Usage: bash check.sh <tests.asm>
#
# Looks for "<rule" markers in each function's asm output.
# FIRE = rule must fire (marker present), KEEP = rule must not fire (no marker).

ASM=${1:?Usage: bash check.sh <tests.asm>}
pass=0 fail=0

check() {
    local fn=$1 expect=$2 desc=$3 marker=${4:-'<rule'}
    local found
    if ! grep -q "^_${fn}:" "$ASM"; then
        printf "FAIL  %-4s  %-40s missing function\n" "$expect" "$fn"
        ((fail++))
        return
    fi
    found=$(awk '/^_'"$fn"':/{p=1;next} /^_[A-Za-z_][A-Za-z_0-9]*:/{p=0} p' "$ASM" | grep -F -c "$marker" || true)
    if [ "$expect" = "FIRE" ] && [ "$found" -gt 0 ]; then
        printf "PASS  FIRE  %-40s %s\n" "$fn" "$desc"
        ((pass++))
    elif [ "$expect" = "KEEP" ] && [ "$found" -eq 0 ]; then
        printf "PASS  KEEP  %-40s %s\n" "$fn" "$desc"
        ((pass++))
    else
        printf "FAIL  %-4s  %-40s %s (hits=%d)\n" "$expect" "$fn" "$desc" "$found"
        ((fail++))
    fi
}

echo "=== SHOULD FIRE ==="
check test_1001_bool_test        FIRE "1001: cjne/cpl -> add"
check test_1013_zero_pair        FIRE "1013: consecutive zero-load" '<rule 1013 '
#check test_1009_zero_extend      FIRE "1009: dead zero-extend OR"    # notUsed() unprovable in __naked asm
#check test_1008_complement       FIRE "1008: 0xFF-x -> cpl"          # notUsed() unprovable in __naked asm
#check test_noreturn_acc_dead     FIRE "_Noreturn: A dead"  # disabled: upstream 302 removes pattern first

echo ""
echo "=== MUST NOT FIRE ==="
check test_1013_acc_live         KEEP "1013: A live, must not fire"
check test_1008_carry_live       KEEP "1008: CY live, must not fire"
check test_literal_call_acc_unknown KEEP "literal call: A unknown"
check test_1010_pointer_dependency KEEP "1010: source uses temporary as pointer" '<rule 1010 '
check test_1012d_dpl_write        KEEP "1012d: save modifies DPTR" '<rule 1012d '
check test_1013_word_destination KEEP "1013: destination is 16-bit" '<rule 1013 '
check test_1013_parity_live      KEEP "1013: parity remains live" '<rule 1013 '
check test_1012_expression_tail KEEP "1012: unsupported address expression" '<rule 1012'

echo ""
echo "=== Plain C tests ==="
check test_1013_plain            FIRE "1012: plain C zero-fill" '<rule 1012'
check test_1012_plain            FIRE "1012: plain C sequential DPTR" '<rule 1012'

echo ""
echo "=== Idata post-decrement ==="
check test_1020_plain            FIRE "1020: post-decrement" '<rule 1020 '
check test_1020_bank1            FIRE "1020: register bank 1" '<rule 1020 '
check test_1020_volatile         KEEP "1020: volatile object" '<rule 1020 '
check test_1020_volatile_alias   KEEP "1020: volatile access" '<rule 1020 '
check test_1020_predecrement     KEEP "1020: pre-decrement" '<rule 1020 '
check test_1020_address_mismatch KEEP "1020: different address" '<rule 1020 '
check test_1020_pointer_temp     KEEP "1020: pointer is temporary" '<rule 1020 '

echo ""
echo "=== Indirect MOV canonicalization ==="
check test_1021_acc_load         FIRE "1021: short accumulator load" '<rule 1021 '
check test_1021_acc_load_bank1   FIRE "1021: r1 in bank 1" '<rule 1021 '
check test_1022_reload           FIRE "1022: pointer reload" '<rule 1022 '
check test_1022_reload_bank1     FIRE "1022: r1 in bank 1" '<rule 1022 '
check test_1022_pointer_alias    FIRE "1022: pointer aliases register bank" '<rule 1022 '
check test_1022_plain_volatile   FIRE "1022: plain volatile C" '<rule 1022 '
check test_1022_acc_cascade      FIRE "1021 + 1022: canonicalization" '<rule 1021 '
check test_1022_acc_cascade      FIRE "1021 + 1022: pointer reload" '<rule 1022 '
check test_1022_other_address   KEEP "1022: different address" '<rule 1022 '
check test_1022_other_pointer   KEEP "1022: different pointer" '<rule 1022 '
check test_1022_store_alias     KEEP "1022: store may modify pointer" '<rule 1022 '
check test_1022_location        KEEP "1022: location-dependent immediate" '<rule 1022 '
check test_1022_label_entry     KEEP "1022: alternate entry" '<rule 1022 '

echo ""
echo "=== Commutative forwarding ==="
check test_1026_and             FIRE "1026: AND, temporary stays live" '<rule 1026 '
check test_1026_or_bank1        FIRE "1026: OR in bank 1" '<rule 1026 '
check test_1027_and             FIRE "1027: register AND" '<rule 1027 '
check test_1026_location        KEEP "1026: location-dependent immediate" '<rule 1026 '
check test_1026_add             KEEP "1026: arithmetic outside scope" '<rule 1026 '
check test_1027_pointer         KEEP "1027: indirect source outside scope" '<rule 1027 '
check test_1027_psw             KEEP "1027: PSW outside scope" '<rule 1027 '

echo ""
total=$((pass + fail))
echo "==============================="
echo "$pass/$total passed, $fail failed"
[ "$fail" -eq 0 ]
