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
echo "=== Zero-test forwarding ==="
check test_1024_dead            FIRE "1024: dead copy" '<rule 1024 '
check test_1024_dead            FIRE "303: removes forwarded copy" 'Peephole 303 removed dead mov r4, a'
check test_1024_live_target     FIRE "1024: forward while retaining live copy" '<rule 1024 '
check test_1024_live_target     KEEP "303: branch target reads temporary" 'Peephole 303 removed dead mov r4, a'
check test_1024_changed_a       KEEP "1024: A changed before branch" '<rule 1024 '

echo ""
echo "=== Masks and zero rotations ==="
check test_1030_rr              FIRE "1030: rotate zero right" '<rule 1030 '
check test_1030_rr              FIRE "272.b: mask after zero rotation" 'Peephole 272.b'
check test_1030_rl              FIRE "1030: rotate zero left" '<rule 1030 '
check test_1030_rrc             KEEP "1030: carry enters A" '<rule 1030 '
check test_1030_rlc             KEEP "1030: carry enters A" '<rule 1030 '
check test_1032_mask            FIRE "1032: OR absorbs cleared bits" '<rule 1032 '
check test_1032_incomplete      KEEP "1032: cleared bits not all restored" '<rule 1032 '
check test_1032_expression_left KEEP "1032: expression in first mask" '<rule 1032 '
check test_1032_expression_right KEEP "1032: expression in second mask" '<rule 1032 '
check test_1032_radix           KEEP "1032: numeric parsers disagree" '<rule 1032 '

echo ""
echo "=== Old-value decrement forwarding ==="
check test_1023_dead            FIRE "1023: old-value zero test" '<rule 1023 '
check test_1023_bank1           FIRE "1023: old-value nonzero test in bank 1" '<rule 1023 '
check test_1023_same            KEEP "1023: source and temporary coincide" '<rule 1023 '
check test_1023_live_target     KEEP "1023: target uses temporary" '<rule 1023 '
check test_1023_live_fallthrough KEEP "1023: fallthrough uses temporary" '<rule 1023 '

echo ""
echo "=== Redundant masks and low-byte comparisons ==="
check test_1031_mask            FIRE "1031: copied value already masked" '<rule 1031 '
check test_1031_bank1           FIRE "1031: copied value in bank 1" '<rule 1031 '
check test_1031_other_mask      KEEP "1031: different mask" '<rule 1031 '
check test_1031_other_register  KEEP "1031: different register" '<rule 1031 '
check test_1033_boundary        FIRE "1033: low byte cannot borrow" '<rule 1033 '
check test_1033_carry_in        KEEP "1033: carry-in may borrow" '<rule 1033 '
check test_1033_acc_source      KEEP "1033: source outside register scope" '<rule 1033 '

echo ""
echo "=== Canonical zero forwarding ==="
check test_1034_zero            FIRE "1034: forward zero across AND" '<rule 1034 '
check test_1034_zero            FIRE "303: remove dead zero copy" 'Peephole 303 removed dead mov r3, a'
check test_1034_live            FIRE "1034: retain live zero copy" '<rule 1034 '
check test_1034_live            KEEP "303: zero copy still observed" 'Peephole 303 removed dead mov r3, a'
check test_1034_changed         KEEP "1034: temporary changed" '<rule 1034 '

echo ""
echo "=== Maximum-byte comparison ==="
check test_1035_max             FIRE "1035: maximum unsigned byte" '<rule 1035 '
check test_1035_other_bound     KEEP "1035: non-maximum bound" '<rule 1035 '
check test_1035_other_entry     KEEP "1035: alternate entry to carry test" '<rule 1035 '
check test_1035_forward         FIRE "1035: forward target" '<rule 1035 '
check test_1035_range           KEEP "1035: range not proven across reserved space" '<rule 1035 '

echo ""
echo "=== Conditional right shift ==="
check test_1036_crc             FIRE "1036: shared shift with conditional CODE read" '<rule 1036 '
check test_1036_entry           KEEP "1036: alternate entry to unshifted path" '<rule 1036 '
check test_1036_carry           KEEP "1036: branches use different carry-in" '<rule 1036 '
check test_1036_location        KEEP "1036: location-dependent table address" '<rule 1036 '
check test_1036_join_entry      FIRE "1036: preserve external entry to join" '<rule 1036 '

echo ""
echo "=== Register copy tracking ==="
check test_copy_restore          KEEP "copy: DPL restore after zero test"      $'mov\tdpl,a'
check test_copy_restore_pop      KEEP "copy: DPL restore after pop"            $'mov\tdpl,a'
check test_copy_acc_reload       KEEP "copy: A reload on fall-through"         $'mov\ta,r'
check test_copy_dpl_changed      FIRE "copy: DPL rewritten by a call"          $'mov\tdpl, r'
check test_copy_join             FIRE "copy: second path into the return"      $'mov\tdpl, r'
check test_copy_final_zero       KEEP "final pass: clr a with A known zero"    $'\tclr\ta'
check test_copy_final_live       FIRE "final pass: clr a with A unknown"       $'\tclr\ta'
check test_copy_sfr_acc          KEEP "copy: acc written through its sfr"      $'removed	mov	a,r7'
check test_copy_sfr_dpl          KEEP "copy: dpl written through its sfr"      $'removed	mov	dptr,#0x1234'
check test_copy_sfr_psw          KEEP "copy: psw written through its sfr"      $'removed	mov	a,r7'
check test_copy_sfr_other        FIRE "copy: unrelated sfr written"            $'removed	mov	a,r7'
check test_copy_label_restore    KEEP "copy: DPTR restore at single-entry label" $'\tmov\tdpl,r'

echo ""
total=$((pass + fail))
echo "==============================="
echo "$pass/$total passed, $fail failed"
[ "$fail" -eq 0 ]
