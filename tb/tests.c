// tests.c - Peephole rule testbench for MCS51
//
// Each function contains a pattern that should or should not be optimized
// by peep_mcs51.def rules. Compile with --peep-asm so inline asm is visible.
//
// Compile: sdcc -mmcs51 --peep-asm --peep-file peep_mcs51.def -S -o tb/tmp/tests.asm tb/tests.c
// Verify:  bash tb/check.sh tb/tmp/tests.asm

// A naked function starts in an unknown register bank, and arN names the bank of the last
// equates (bank 0 here): tests naming arN select their bank first.

// helpers
_Noreturn void boot_vec(void) __naked { __asm ljmp 0x3800 __endasm; }

// =====================================================================
// SHOULD FIRE - rule must optimize
// =====================================================================

// 01: rule 1013 - consecutive zero-load -> clr a / mov Rn,a
// (a is overwritten before ret: what an inline ret leaves live is unknown)
void test_1013_zero_pair(void) __naked {
    __asm
    mov  r0,#0x00
    mov  r1,#0x00
00011$:
    mov  0x80,r0
    mov  0x81,r1
    mov  a,r2
    ret
    __endasm;
}

// 02: rule 1001 - cjne a,#0x01 / cpl c -> add a,#0xff
void test_1001_bool_test(void) __naked {
    __asm
    cjne a,#0x01,00021$
00021$:
    cpl  c
00022$:
    jc   00023$
    mov  0x80,r0
    mov  a,r2
    ret
00023$:
    mov  0x81,r0
    mov  a,r2
    ret
    __endasm;
}

// 03: rule 1009 - dead zero-extend OR
void test_1009_zero_extend(void) __naked {
    __asm
    anl psw,#0xe7
    mov  r5,#0x00
    orl  ar6,a
    mov  a,r5
    orl  ar7,a
00031$:
    mov  0x80,r6
    ret
    __endasm;
}

// 04: rule 1010 - bit-mask OR merge
// DISABLED: upstream Peephole 302 removes mov r7,a (r7 dead after orl),
// but rule 1010 requires notUsed(r7). Cannot test in isolation.
//void test_1010_bitmask_merge(void) __naked {
//    __asm
//    anl  a,#0x0f
//    mov  r7,a
//    mov  a,r6
//    orl  a,r7
//00041$:
//    mov  0x80,a
//    ret
//    __endasm;
//}


// 05: rule 1008 - ones complement 0xFF - x -> cpl
void test_1008_complement(void) __naked {
    __asm
    mov  a,#0xff
    clr  c
    subb a,r7
00051$:
    mov  0x80,a
    ret
    __endasm;
}

// 06: rule 1013 fires before _Noreturn call (A dead - no return)
// DISABLED: upstream Peephole 302 removes mov r0,#0x00 before our rule fires.
// Upstream sees _Noreturn -> r0 dead -> removes. Cannot test rule 1013 in isolation.
//void test_noreturn_acc_dead(void) __naked {
//    __asm
//    mov  r0,#0x00
//    mov  0x80,r0
//00061$:
//    lcall _boot_vec
//    ret
//    __endasm;
//}

// =====================================================================
// MUST NOT FIRE - rule must not optimize
// =====================================================================

// 07: rule 1013 must not fire - A is live after
void test_1013_acc_live(void) __naked {
    __asm
    mov  r0,#0x00
    mov  r1,#0x00
00071$:
    mov  0x80,a
    ret
    __endasm;
}

// 08: rule 1008 must not fire - carry is live after subb
void test_1008_carry_live(void) __naked {
    __asm
    mov  a,#0xff
    clr  c
    subb a,r7
00081$:
    jc   00082$
    mov  0x80,a
    ret
00082$:
    mov  0x81,a
    ret
    __endasm;
}

// 09: rule 1013 must not fire before literal call (no symbol info, A unknown)
void test_literal_call_acc_unknown(void) __naked {
    __asm
    mov  r0,#0x00
00091$:
    lcall 0x3800
    ret
    __endasm;
}

// =====================================================================
// Plain C tests (no __naked, no inline asm)
// SDCC codegen produces patterns naturally, peephole optimizes them.
// =====================================================================

#include <stdint.h>
volatile __xdata uint8_t xbuf[8];

// 10: rule 1013 - zeroing multiple xdata bytes
void test_1013_plain(void) {
    xbuf[0] = 0;
    xbuf[1] = 0;
    xbuf[2] = 0;
    xbuf[3] = 0;
    xbuf[4] = 0;
    xbuf[5] = 0;
}

// 11: rule 1012 - sequential xdata writes to adjacent addresses
void test_1012_plain(void) {
    xbuf[0] = 0x41;
    xbuf[1] = 0x42;
    xbuf[2] = 0x43;
    xbuf[3] = 0x44;
}

__idata uint8_t post_count;
volatile __idata uint8_t post_volatile;
__sfr __at (0x90) post_sink;

void test_1020_plain(void) {
    while (post_count--) post_sink = post_count;
}

void test_1020_bank1(void) __using(1) {
    while (post_count--) post_sink = post_count;
}

void test_1020_volatile(void) {
    while (post_volatile--) post_sink = post_volatile;
}

void test_1020_volatile_alias(void) {
    volatile __idata uint8_t *p = &post_count;
    while ((*p)--) post_sink = *p;
}

void test_1020_predecrement(void) {
    while (--post_count) post_sink = post_count;
}

void test_1020_address_mismatch(void) __naked {
    __asm
    anl psw,#0xe7
    mov r0,#_post_count
    mov ar5,@r0
    mov r0,#_post_volatile
    mov a,r5
    dec a
    mov @r0,a
    mov a,r5
    mov 0x90,a
    ret
    __endasm;
}

void test_1020_pointer_temp(void) __naked {
    __asm
    anl psw,#0xe7
    mov r0,#_post_count
    mov ar0,@r0
    mov r0,#_post_count
    mov a,r0
    dec a
    mov @r0,a
    mov a,r0
    mov 0x90,a
    ret
    __endasm;
}

void test_1010_pointer_dependency(void) __naked {
    __asm
    anl a,#0xff
    mov r0,a
    mov a,@r0
    orl a,r0
    mov 0x91,a
    mov r0,#0x42
    mov 0x92,r0
    ret
    __endasm;
}

void test_1012d_dpl_write(void) __naked {
    __asm
    mov dptr,#0x1234
    movx a,@dptr
    mov dpl,a
    mov dptr,#0x1235
    movx @dptr,a
    ret
    __endasm;
}

void test_1013_word_destination(void) __naked {
    __asm
    mov dptr,#0x00
    mov a,#0x55
    movx @dptr,a
    ret
    __endasm;
}

void test_1013_parity_live(void) __naked {
    __asm
    mov r7,#0x00
    mov c,p
    mov 0x98,c
    mov a,#0x55
    mov 0x91,a
    mov 0x92,r7
    ret
    __endasm;
}

void test_1012_expression_tail(void) __naked {
    __asm
    mov dptr,#(_xbuf + 1 + 1)
    movx a,@dptr
    mov dptr,#(_xbuf + 2)
    movx @dptr,a
    ret
    __endasm;
}

void test_1021_acc_load(void) __naked {
    __asm
    mov acc,@r0
    mov 0x90,a
    ret
    __endasm;
}

void test_1021_acc_load_bank1(void) __naked __using(1) {
    __asm
    mov acc,@r1
    mov 0x90,a
    ret
    __endasm;
}

void test_1022_reload(void) __naked {
    __asm
    mov r0,#_post_volatile
    mov a,@r0
    mov r0,#_post_volatile
    inc a
    mov @r0,a
    ret
    __endasm;
}

void test_1022_reload_bank1(void) __naked __using(1) {
    __asm
    mov r1,#_post_volatile
    mov a,@r1
    mov r1,#_post_volatile
    dec a
    mov @r1,a
    ret
    __endasm;
}

void test_1022_pointer_alias(void) __naked __using(1) {
    __asm
    mov r1,#0x09
    mov a,@r1
    mov r1,#0x09
    inc a
    mov @r1,a
    ret
    __endasm;
}

void test_1022_plain_volatile(void) {
    post_volatile++;
}

void test_1022_acc_cascade(void) __naked {
    __asm
    mov r0,#_post_volatile
    mov acc,@r0
    mov r0,#_post_volatile
    inc a
    mov @r0,a
    ret
    __endasm;
}

void test_1022_other_address(void) __naked {
    __asm
    mov r0,#_post_count
    mov a,@r0
    mov r0,#_post_volatile
    mov @r0,a
    ret
    __endasm;
}

void test_1022_other_pointer(void) __naked {
    __asm
    mov r0,#_post_count
    mov a,@r1
    mov r0,#_post_count
    mov @r0,a
    ret
    __endasm;
}

void test_1022_store_alias(void) __naked {
    __asm
    mov r0,#0x00
    mov @r0,a
    mov r0,#0x00
    mov a,@r0
    mov 0x90,a
    ret
    __endasm;
}

void test_1022_location(void) __naked {
    __asm
    mov r0,#<.
    mov a,@r0
    mov r0,#<.
    mov @r0,a
    ret
    __endasm;
}

void test_1022_label_entry(void) __naked {
    __asm
    jb 0x90,00991$
    mov r0,#_post_count
    mov a,@r0
00991$:
    mov r0,#_post_count
    mov @r0,a
    ret
    __endasm;
}

void test_1026_and(void) __naked {
    __asm
    mov r7,a
    mov a,#0x04
    anl a,r7
    mov 0x90,a
    mov 0x91,r7
    ret
    __endasm;
}

void test_1026_or_bank1(void) __naked __using(1) {
    __asm
    mov r1,a
    mov a,#0x08
    orl a,r1
    mov 0x90,a
    mov 0x91,r1
    ret
    __endasm;
}

void test_1027_and(void) __naked {
    __asm
    mov r7,a
    mov a,r6
    anl a,r7
    mov 0x90,a
    mov 0x91,r7
    ret
    __endasm;
}

void test_1026_location(void) __naked {
    __asm
    mov r7,a
    mov a,#<.
    anl a,r7
    mov 0x90,a
    mov 0x91,r7
    ret
    __endasm;
}

void test_1026_add(void) __naked {
    __asm
    mov r7,a
    mov a,#0x04
    add a,r7
    mov 0x90,a
    mov 0x91,r7
    ret
    __endasm;
}

void test_1027_pointer(void) __naked {
    __asm
    mov r0,a
    mov a,@r0
    anl a,r0
    mov 0x90,a
    mov 0x91,r0
    ret
    __endasm;
}

void test_1027_psw(void) __naked {
    __asm
    mov r7,a
    mov a,psw
    anl a,r7
    mov 0x90,a
    mov 0x91,r7
    ret
    __endasm;
}

void test_1024_dead(void) __naked {
    __asm
    mov r4,a
    jz 00992$
    mov dpl,r4
    mov 0x90,dpl
00992$:
    mov r4,#0x55
    mov 0x91,r4
    ret
    __endasm;
}

void test_1024_live_target(void) __naked {
    __asm
    mov r4,a
    jz 00993$
    mov dpl,r4
    mov 0x90,dpl
00993$:
    mov 0x91,r4
    ret
    __endasm;
}

void test_1024_changed_a(void) __naked {
    __asm
    mov r4,a
    inc a
    jz 00994$
    mov dpl,r4
    mov 0x90,dpl
00994$:
    mov 0x91,r4
    ret
    __endasm;
}

void test_1030_rr(void) __naked {
    __asm
    clr a
    rr a
    anl a,#0xf8
    mov 0x90,a
    ret
    __endasm;
}

void test_1030_rl(void) __naked {
    __asm
    clr a
    rl a
    mov 0x90,a
    ret
    __endasm;
}

void test_1030_rrc(void) __naked {
    __asm
    setb c
    clr a
    rrc a
    mov 0x90,a
    mov 0x98,c
    ret
    __endasm;
}

void test_1030_rlc(void) __naked {
    __asm
    setb c
    clr a
    rlc a
    mov 0x90,a
    mov 0x98,c
    ret
    __endasm;
}

void test_1032_mask(void) __naked {
    __asm
    mov a,0x90
    anl a,#0xfc
    orl a,#0x03
    mov 0x90,a
    ret
    __endasm;
}

void test_1032_incomplete(void) __naked {
    __asm
    anl a,#0xf0
    orl a,#0x01
    mov 0x90,a
    ret
    __endasm;
}

void test_1032_expression_left(void) __naked {
    __asm
    anl a,#0xfc-1
    orl a,#0x03
    mov 0x90,a
    ret
    __endasm;
}

void test_1032_expression_right(void) __naked {
    __asm
    anl a,#0xfc
    orl a,#0x03-1
    mov 0x90,a
    ret
    __endasm;
}

void test_1032_radix(void) __naked {
    __asm
    anl a,#037
    orl a,#0xda
    mov 0x90,a
    ret
    __endasm;
}

// SDAS: 0q37 is 31, not 37. Bit 5 would no longer be cleared.
void test_1032_octal(void) __naked {
    __asm
    anl a,#0q37
    orl a,#0xda
    mov 0x90,a
    ret
    __endasm;
}

void test_1023_dead(void) __naked {
    __asm
    anl psw,#0xe7
    mov ar6,r7
    dec r7
    mov a,r6
    jz 00995$
    mov 0x90,a
00995$:
    mov r6,#0x55
    mov 0x91,r6
    ret
    __endasm;
}

void test_1023_bank1(void) __naked __using(1) {
    __asm
    mov psw,#0x08
    mov ar5,r7
    dec r7
    mov a,r5
    jnz 00996$
    mov 0x90,a
00996$:
    mov r5,#0x55
    mov 0x91,r5
    ret
    __endasm;
}

void test_1023_same(void) __naked {
    __asm
    anl psw,#0xe7
    mov ar7,r7
    dec r7
    mov a,r7
    mov 0x90,a
    mov r7,#0x55
    mov 0x91,r7
    ret
    __endasm;
}

void test_1023_live_target(void) __naked {
    __asm
    anl psw,#0xe7
    mov ar6,r7
    dec r7
    mov a,r6
    jz 00997$
    mov 0x90,a
00997$:
    mov 0x91,r6
    ret
    __endasm;
}

void test_1023_live_fallthrough(void) __naked {
    __asm
    anl psw,#0xe7
    mov ar6,r7
    dec r7
    mov a,r6
    jz 00998$
    mov 0x90,r6
00998$:
    mov r6,#0x55
    mov 0x91,r6
    ret
    __endasm;
}

void test_1031_mask(void) __naked {
    __asm
    anl psw,#0xe7
    anl a,#0x0f
    mov r4,a
    anl ar4,#0x0f
    mov 0x90,a
    mov 0x91,r4
    ret
    __endasm;
}

void test_1031_bank1(void) __naked __using(1) {
    __asm
    mov psw,#0x08
    anl a,#0x0f
    mov r4,a
    anl ar4,#0x0f
    mov 0x90,a
    mov 0x91,r4
    ret
    __endasm;
}

void test_1031_other_mask(void) __naked {
    __asm
    anl psw,#0xe7
    anl a,#0x0f
    mov r4,a
    anl ar4,#0x07
    mov 0x90,a
    mov 0x91,r4
    ret
    __endasm;
}

void test_1031_other_register(void) __naked {
    __asm
    anl psw,#0xe7
    anl a,#0x0f
    mov r4,a
    anl ar5,#0x0f
    mov 0x90,a
    mov 0x91,r5
    ret
    __endasm;
}

void test_1033_boundary(void) __naked {
    __asm
    clr c
    mov a,#0xff
    subb a,r4
    mov a,#0x2f
    subb a,r5
    mov 0x90,a
    mov 0x91,psw
    ret
    __endasm;
}

void test_1033_carry_in(void) __naked {
    __asm
    setb c
    mov a,#0xff
    subb a,r4
    mov a,#0x2f
    subb a,r5
    mov 0x90,a
    mov 0x91,psw
    ret
    __endasm;
}

void test_1033_acc_source(void) __naked {
    __asm
    clr c
    mov a,#0xff
    subb a,acc
    mov a,#0x2f
    subb a,r5
    mov 0x90,a
    mov 0x91,psw
    ret
    __endasm;
}

void test_1034_zero(void) __naked {
    __asm
    anl psw,#0xe7
    clr a
    mov r3,a
    mov a,r2
    anl ar4,a
    mov a,r3
    anl ar5,a
    mov 0x90,r4
    mov 0x91,r5
    mov r3,#0x55
    mov 0x92,r3
    ret
    __endasm;
}

void test_1034_live(void) __naked {
    __asm
    anl psw,#0xe7
    clr a
    mov r3,a
    mov a,r2
    anl ar4,a
    mov a,r3
    anl ar5,a
    mov 0x90,r4
    mov 0x91,r5
    mov 0x92,r3
    ret
    __endasm;
}

void test_1034_changed(void) __naked {
    __asm
    anl psw,#0xe7
    clr a
    mov r3,a
    mov a,r2
    orl ar3,a
    mov a,r3
    anl ar5,a
    mov 0x90,a
    mov 0x91,r3
    ret
    __endasm;
}

void test_1035_max(void) __naked {
    __asm
00990$:
    mov 0x90,r7
    cjne r7,#0xff,00989$
00989$:
    jc 00990$
    mov 0x98,c
    ret
    __endasm;
}

void test_1035_other_bound(void) __naked {
    __asm
00988$:
    mov 0x90,r7
    cjne r7,#0xfe,00987$
00987$:
    jc 00988$
    mov 0x98,c
    ret
    __endasm;
}

void test_1035_other_entry(void) __naked {
    __asm
    jb 0x90,00985$
00986$:
    mov 0x90,r7
    cjne r7,#0xff,00985$
00985$:
    jc 00986$
    mov 0x98,c
    ret
    __endasm;
}

void test_1035_forward(void) __naked {
    __asm
    cjne r7,#0xff,00984$
00984$:
    jc 00983$
    mov 0x90,r7
00983$:
    mov 0x98,c
    ret
    __endasm;
}

void test_1035_range(void) __naked {
    __asm
    cjne r7,#0xff,00982$
00982$:
    jc 00981$
    .ds 123
00981$:
    mov 0x98,c
    ret
    __endasm;
}

void test_1036_crc(void) __naked {
    __asm
    mov a,r4
    jnb acc.0,00980$
    clr c
    rrc a
    mov dptr,#0x1234
    movc a,@a+dptr
    mov r4,a
    sjmp 00979$
00980$:
    mov a,r4
    clr c
    rrc a
    mov r4,a
00979$:
    mov 0x90,a
    mov 0x91,r4
    mov 0x92,dpl
    mov 0x93,dph
    mov 0x94,psw
    ret
    __endasm;
}

void test_1036_entry(void) __naked {
    __asm
    jb 0x90,00978$
    mov a,r4
    jnb acc.0,00978$
    clr c
    rrc a
    mov dptr,#0x1234
    movc a,@a+dptr
    mov r4,a
    sjmp 00977$
00978$:
    mov a,r4
    clr c
    rrc a
    mov r4,a
00977$:
    mov 0x90,a
    mov 0x91,r4
    mov 0x92,dpl
    mov 0x93,dph
    mov 0x94,psw
    ret
    __endasm;
}

void test_1036_carry(void) __naked {
    __asm
    mov a,r4
    jnb acc.0,00976$
    setb c
    rrc a
    mov dptr,#0x1234
    movc a,@a+dptr
    mov r4,a
    sjmp 00975$
00976$:
    mov a,r4
    clr c
    rrc a
    mov r4,a
00975$:
    mov 0x90,a
    mov 0x91,r4
    mov 0x92,dpl
    mov 0x93,dph
    mov 0x94,psw
    ret
    __endasm;
}

void test_1036_location(void) __naked {
    __asm
    mov a,r4
    jnb acc.0,00974$
    clr c
    rrc a
    mov dptr,#.
    movc a,@a+dptr
    mov r4,a
    sjmp 00973$
00974$:
    mov a,r4
    clr c
    rrc a
    mov r4,a
00973$:
    mov 0x90,a
    mov 0x91,r4
    mov 0x92,dpl
    mov 0x93,dph
    mov 0x94,psw
    ret
    __endasm;
}

void test_1036_join_entry(void) __naked {
    __asm
    jb 0x90,00971$
    mov a,r4
    jnb acc.0,00972$
    clr c
    rrc a
    mov dptr,#0x1234
    movc a,@a+dptr
    mov r4,a
    sjmp 00971$
00972$:
    mov a,r4
    clr c
    rrc a
    mov r4,a
00971$:
    mov 0x90,a
    mov 0x91,r4
    mov 0x92,dpl
    mov 0x93,dph
    mov 0x94,psw
    ret
    __endasm;
}

// =====================================================================
// Register copy tracking: rtrack copy classes and the final retrack pass.
// rtrack reads generated code only (inline asm loses its tabs in the
// preprocessor), so these are plain C tests checked by the absence of
// the instruction that becomes redundant.
// =====================================================================

__data uint8_t dbyte;
uint8_t copy_callee(uint8_t v) { return v ^ 0x5a; }

// the return value is tested through a copy and written back to DPL unchanged
uint8_t test_copy_restore(void) {
    uint8_t r = copy_callee(5);
    if (r) return r;
    return copy_callee(6);
}

// same, with a live register saved and restored around the call
uint8_t test_copy_restore_pop(uint8_t v) {
    uint8_t w = v + 3;
    uint8_t r = copy_callee(dbyte);
    if (r) return r;
    xbuf[0] = w;
    return 0;
}

// A still equals its copy on the fall-through edge of the zero test
void test_copy_acc_reload(void) {
    uint8_t r = copy_callee(5);
    if (r) xbuf[1] = r;
}

// DPL is overwritten by a second call before the return
uint8_t test_copy_dpl_changed(void) {
    uint8_t r = copy_callee(5);
    xbuf[0] = copy_callee(6);
    if (r) return r;
    return 0;
}

// a second path reaches the return with another value
uint8_t test_copy_join(uint8_t v) {
    uint8_t r = copy_callee(dbyte);
    if (v) r = 5;
    return r;
}

// the final pass sees the inverted jump: A is zero where "clr a" was generated
void test_copy_final_zero(uint16_t v) {
    if (v == 0) xbuf[0] = 0;
}

// A is nonzero on the fall-through edge, so the clear stays
void test_copy_final_live(uint8_t v) {
    if (v) xbuf[0] = 0;
}

// a direct write to acc through its own symbol breaks the copy
__sfr __at(0xE0) copy_acc;
void test_copy_sfr_acc(uint8_t v) {
    xbuf[0] = v;
    copy_acc = 0x55;
    xbuf[1] = v;
}

// a direct write to dpl through its own symbol forgets the known DPTR
__sfr __at(0x82) copy_dpl;
#define copy_port (*(volatile __xdata uint8_t *)0x1234)
void test_copy_sfr_dpl(uint8_t v) {
    copy_port = v;
    copy_dpl = 0x55;
    copy_port = v;
}

// a direct write to psw may switch the register bank
__sfr __at(0xD0) copy_psw;
void test_copy_sfr_psw(uint8_t v) {
    xbuf[0] = v;
    copy_psw = 0x08;
    xbuf[1] = v;
}

// the write touches another sfr: A still holds the copy
__sfr __at(0x90) copy_p1;
void test_copy_sfr_other(uint8_t v) {
    xbuf[0] = v;
    copy_p1 = 0x55;
    xbuf[1] = v;
}

// the non-null path and the else arm are each entered by one jump: DPTR
// still holds the returned pointer there
__xdata uint8_t *dget(uint8_t n);

uint8_t test_copy_label_restore(uint8_t n, uint8_t mode) {
    __xdata uint8_t *p = dget(n);
    if (!p)
        return 0;
    if (mode == 2)
        *p = 0x80;
    else if (n & 0x07)
        *p = 0x7f;
    return 1;
}

// =====================================================================
// Sequential DPTR store with a register load in between (1012g)
// =====================================================================

#include <stdbool.h>
volatile __xdata uint8_t dbuf[4];
__xdata uint8_t dout[3];

// register load between two sequential stores
void test_1012g_reg(void) __naked {
    __asm
    mov dptr,#_dout
    mov a,r7
    movx @dptr,a
    mov r6,0x30
    mov dptr,#(_dout + 0x0001)
    mov a,r6
    movx @dptr,a
    ret
    __endasm;
}

// volatile target: no access is added or removed, only the address load
void test_1012g_volatile(void) __naked {
    __asm
    mov dptr,#_dbuf
    mov a,r7
    movx @dptr,a
    mov b,0x30
    mov dptr,#(_dbuf + 0x0001)
    mov a,b
    movx @dptr,a
    ret
    __endasm;
}

// intervening load writes DPL
void test_1012g_dpl(void) __naked {
    __asm
    mov dptr,#_dout
    mov a,r7
    movx @dptr,a
    mov dpl,r6
    mov dptr,#(_dout + 0x0001)
    movx @dptr,a
    ret
    __endasm;
}

// intervening load writes DPL by direct address
void test_1012g_direct(void) __naked {
    __asm
    mov dptr,#_dout
    mov a,r7
    movx @dptr,a
    mov 0x82,r6
    mov dptr,#(_dout + 0x0001)
    movx @dptr,a
    ret
    __endasm;
}

// intervening load selects another register bank
void test_1012g_psw(void) __naked {
    __asm
    mov dptr,#_dout
    mov a,r7
    movx @dptr,a
    mov psw,#0x08
    mov dptr,#(_dout + 0x0001)
    movx @dptr,a
    ret
    __endasm;
}

// next address is two bytes ahead
void test_1012g_offset(void) __naked {
    __asm
    mov dptr,#_dout
    mov a,r7
    movx @dptr,a
    mov r6,0x30
    mov dptr,#(_dout + 0x0002)
    movx @dptr,a
    ret
    __endasm;
}

// label between store and next address
void test_1012g_label(void) __naked {
    __asm
    jb 0x90,00801$
    mov dptr,#_dout
    mov a,r7
    movx @dptr,a
    mov r6,0x30
00801$:
    mov dptr,#(_dout + 0x0001)
    movx @dptr,a
    ret
    __endasm;
}

// plain C: byte split of a parameter between consecutive stores
void dsink(__xdata uint8_t *p);

void test_1012g_plain(uint8_t b, uint16_t w) {
    dout[0] = b;
    dout[1] = w & 0xff;
    dout[2] = w >> 8;
    dsink(dout);
}

// =====================================================================
// Single-bit tests (1037a/b) and Boolean select (1038)
// =====================================================================

extern void sink(void);
uint8_t gate, level;

// a spill bit is resolved through the iCode operand: not a PSW bit, so A is dead
bool test_1037_spill_and(uint8_t x, uint8_t y) { return (x & 1) && y; }

bool test_1037_spill_or(uint8_t x, uint8_t y) { return (x & 1) || y; }

// a carry store to a spill location is dead at return
__xdata uint8_t spill_step;
bool test_spill_store_dead(void) { return spill_step != 0; }

// a user bit named like a spill location is a port pin: the store stays
__sbit __at (0x90) sloc1_port;
uint8_t test_spill_name_sbit(void) __naked {
    __asm
    mov  _sloc1_port,c
    clr  a
    rlc  a
    mov  dpl,a
    ret
    __endasm;
}

// a register read through its direct address keeps the load
__sfr __at (0xe0) acc_alias;
void test_alias_acc(void) __naked {
    __asm
    mov  a,#0x05
    mov  0x90,0xe0
    ret
    __endasm;
}

void test_alias_acc_named(void) __naked {
    __asm
    mov  a,#0x05
    mov  0x90,_acc_alias
    ret
    __endasm;
}

void test_alias_acc_bit(void) __naked {
    __asm
    mov  a,#0x05
    mov  c,0xe0
    mov  0x90,c
    ret
    __endasm;
}

void test_alias_b(void) __naked {
    __asm
    mov  b,#0x05
    mov  0x90,0xf0
    ret
    __endasm;
}

void test_alias_dpl(void) __naked {
    __asm
    mov  dpl,#0x05
    mov  0x90,0x82
    ret
    __endasm;
}

// an upper case jump is still a jump: r7 is read at its target
void test_upper_case_jump(void) __naked {
    __asm
    mov  r7,#0x05
    JZ   00031$
    mov  r7,#0x06
    mov  0x90,r7
    ret
00031$:
    mov  0x90,r7
    ret
    __endasm;
}

// in bank 0, address 7 is r7
void test_alias_r7(void) __naked {
    __asm
    mov  r7,#0x05
    mov  0x90,0x07
    ret
    __endasm;
}

// mask result dead on both edges
void test_1037b_and(uint8_t x) { if ((bool)(x & 1) && gate) sink(); }

void test_1037a_or(uint8_t x) { if ((bool)(x & 1) || gate) level = 3; }

uint8_t test_1037b_return(uint8_t x) { if ((bool)(x & 1)) return 3; return gate; }

// the memory parameter is a renamed symbol: resolved through the iCode, not a PSW alias
void test_1037b_parm(uint8_t x, uint8_t y) { if ((bool)(x & 1)) gate = y; }

void test_1037b_using1(uint8_t x) __using(1) { if ((bool)(x & 1)) level = 3; else level = 5; }

// tgtx is a referenced label whose name extends the real target tgt, which reads A.
// The label lookup must resolve tgt exactly, not the first label with that prefix.
void test_1037a_prefix(void) __naked {
    __asm
    mov a,0x92
    anl a,#0x01
    jnz tgt
    jc tgtx
    ret
tgtx:
    mov 0x94,#0
    ret
tgt:
    mov 0x95,a
    ret
    __endasm;
}

__bit flag_bit;

// both edges write an ordinary bit before A is overwritten
void test_1037a_known_bit(void) __naked {
    __asm
    mov a,0x92
    anl a,#0x01
    jnz 00369$
    clr _flag_bit
    sjmp 00370$
00369$:
    setb _flag_bit
00370$:
    mov c,_flag_bit
    clr a
    rlc a
    mov 0x93,a
    ret
    __endasm;
}

// A overwritten on both edges, register bank 1
void test_1037a_bank1(void) __naked __using(1) {
    __asm
    mov a,r7
    anl a,#0x01
    jnz 00371$
    mov a,#0x55
    sjmp 00372$
00371$:
    mov a,#0xaa
00372$:
    mov 0x93,a
    ret
    __endasm;
}

// branch target reads A
void test_1037a_target_a(void) __naked {
    __asm
    mov a,0x92
    anl a,#0x01
    jnz 00373$
    mov a,#0x55
    sjmp 00374$
00373$:
    mov 0x91,a
    mov a,#0xaa
00374$:
    mov 0x93,a
    ret
    __endasm;
}

// fall-through reads A
void test_1037b_fallthrough_a(void) __naked {
    __asm
    mov a,0x92
    anl a,#0x01
    jz 00375$
    mov 0x91,a
    mov a,#0x55
    sjmp 00376$
00375$:
    mov a,#0xaa
00376$:
    mov 0x93,a
    ret
    __endasm;
}

// branch target reads P
void test_1037a_parity(void) __naked {
    __asm
    mov a,0x92
    anl a,#0x01
    jnz 00377$
    mov a,#0x55
    sjmp 00378$
00377$:
    mov c,p
    mov 0x90,c
    mov a,#0xaa
00378$:
    mov 0x93,a
    ret
    __endasm;
}

// fall-through reads PSW
void test_1037b_psw(void) __naked {
    __asm
    mov a,0x92
    anl a,#0x01
    jz 00379$
    push psw
    pop 0x91
    mov a,#0x55
    sjmp 00380$
00379$:
    mov a,#0xaa
00380$:
    mov 0x93,a
    ret
    __endasm;
}

// jnz reaches exactly +127; jb ends where jnz ended, so it still reaches
void test_1037a_range(void) __naked {
    __asm
    mov a,0x92
    anl a,#0x01
    jnz 00381$
    mov 0x30,#0x00
    mov 0x31,#0x01
    mov 0x32,#0x02
    mov 0x33,#0x03
    mov 0x34,#0x04
    mov 0x35,#0x05
    mov 0x36,#0x06
    mov 0x37,#0x07
    mov 0x38,#0x08
    mov 0x39,#0x09
    mov 0x3a,#0x0a
    mov 0x3b,#0x0b
    mov 0x3c,#0x0c
    mov 0x3d,#0x0d
    mov 0x3e,#0x0e
    mov 0x3f,#0x0f
    mov 0x40,#0x10
    mov 0x41,#0x11
    mov 0x42,#0x12
    mov 0x43,#0x13
    mov 0x44,#0x14
    mov 0x45,#0x15
    mov 0x46,#0x16
    mov 0x47,#0x17
    mov 0x48,#0x18
    mov 0x49,#0x19
    mov 0x4a,#0x1a
    mov 0x4b,#0x1b
    mov 0x4c,#0x1c
    mov 0x4d,#0x1d
    mov 0x4e,#0x1e
    mov 0x4f,#0x1f
    mov 0x50,#0x20
    mov 0x51,#0x21
    mov 0x52,#0x22
    mov 0x53,#0x23
    mov 0x54,#0x24
    mov 0x55,#0x25
    mov 0x56,#0x26
    mov 0x57,#0x27
    mov 0x58,#0x28
    mov 0x59,#0x29
    nop
00381$:
    mov a,#0xaa
    mov 0x93,a
    ret
    __endasm;
}

volatile __xdata __at(0xe600) uint8_t out_reg;

// (w & 1) ? 1 : 0 as a diamond
void test_1038_select(uint16_t w, uint8_t in) {
    if (in)
        return;
    out_reg = (w & 1) ? 1 : 0;
}

void test_1038_bank1(void) __naked __using(1) {
    __asm
    mov a,0x92
    jnb acc.0,00383$
    mov r5,#0x01
    sjmp 00384$
00383$:
    clr a
    mov r5,a
00384$:
    mov a,r5
    mov 0x93,a
    ret
    __endasm;
}

// A read after the join
void test_1038_a_live(void) __naked {
    __asm
    mov a,0x92
    jnb acc.0,00385$
    mov r5,#0x01
    sjmp 00386$
00385$:
    clr a
    mov r5,a
00386$:
    mov 0x93,a
    mov 0x94,r5
    ret
    __endasm;
}

// P read after the join
void test_1038_parity(void) __naked {
    __asm
    mov a,0x92
    jnb acc.0,00387$
    mov r5,#0x01
    sjmp 00388$
00387$:
    clr a
    mov r5,a
00388$:
    mov c,p
    mov 0x90,c
    mov a,r5
    mov 0x93,a
    ret
    __endasm;
}

// 00389$ is entered from elsewhere with an arbitrary A
void test_1038_other_entry(void) __naked {
    __asm
    mov a,0x91
    jz 00389$
    mov a,0x92
    jnb acc.0,00389$
    mov r5,#0x01
    sjmp 00390$
00389$:
    clr a
    mov r5,a
00390$:
    mov a,r5
    mov 0x93,a
    ret
    __endasm;
}

// arms write different registers
void test_1038_other_register(void) __naked {
    __asm
    mov a,0x92
    jnb acc.0,00391$
    mov r5,#0x01
    sjmp 00392$
00391$:
    clr a
    mov r6,a
00392$:
    mov a,r5
    mov 0x93,a
    mov 0x94,r6
    ret
    __endasm;
}

// =====================================================================
// Bounded shifts (1040a/b)
// =====================================================================

__xdata uint8_t ring4[32][4];
__xdata uint8_t ring2[128][2];
__xdata uint8_t ring_wide[128][4];
__xdata uint16_t count;

// index scaled by 4 after a 0x1f mask
__xdata uint8_t *test_1040a_two(void) { return ring4[count % 32]; }

__xdata uint8_t *test_1040a_using1(void) __using(1) { return ring4[count % 32]; }

// index scaled by 2 after a 0x7f mask
__xdata uint8_t *test_1040b_one(void) { return ring2[count % 128]; }

// results leave through DPL/DPH, outside the in-place register shape
uint16_t test_1040_high_mask(void) { return (count & 0xc0) << 1; }

uint16_t test_1040_low_mask(void) { return (count & 0x7f) << 1; }

uint16_t test_1040_three(void) { return (count & 0x1f) << 3; }

volatile __xdata uint16_t vcount;

// volatile source is read before the window
__xdata uint8_t *test_1040a_volatile(void) { return ring4[vcount % 32]; }

// 0x7f mask: the second doubling may carry into the high byte
__xdata uint8_t *test_1040_wide(void) { return ring_wide[count % 128]; }

// mask reaches bit 7
void test_1040_mask_0x80(void) __naked {
    __asm
    anl psw,#0xe7
    anl ar6,#0x80
    clr a
    mov r7,a
    mov a,r6
    add a,r6
    mov r6,a
    mov a,r7
    rlc a
    mov r7,a
    mov 0x93,r6
    mov 0x94,r7
    ret
    __endasm;
}

// symbolic mask
void test_1040_symbol_mask(void) __naked {
    __asm
    anl psw,#0xe7
    anl ar6,#_count
    clr a
    mov r7,a
    mov a,r6
    add a,r6
    mov r6,a
    mov a,r7
    rlc a
    mov r7,a
    mov 0x93,r6
    mov 0x94,r7
    ret
    __endasm;
}

// 0q200 sets bit 7. Reading the decimal prefix alone would give zero.
void test_1040_octal(void) __naked {
    __asm
    anl psw,#0xe7
    anl ar6,#0q200
    clr a
    mov r7,a
    mov a,r6
    add a,r6
    mov r6,a
    mov a,r7
    rlc a
    mov r7,a
    mov 0x93,r6
    mov 0x94,r7
    ret
    __endasm;
}

// A leading zero does not change the SDAS default radix.
void test_1040_radix(void) __naked {
    __asm
    anl psw,#0xe7
    anl ar6,#077
    clr a
    mov r7,a
    mov a,r6
    add a,r6
    mov r6,a
    mov a,r7
    rlc a
    mov r7,a
    mov 0x93,r6
    mov 0x94,r7
    ret
    __endasm;
}

// high and low byte registers coincide
void test_1040_same_register(void) __naked {
    __asm
    anl psw,#0xe7
    anl ar6,#0x1f
    clr a
    mov r6,a
    mov a,r6
    add a,r6
    mov r6,a
    mov a,r6
    rlc a
    mov r6,a
    mov 0x93,r6
    ret
    __endasm;
}

// 00396$ enters the shift with an unbounded r6
void test_1040_entry(void) __naked {
    __asm
    anl psw,#0xe7
    mov a,0x91
    jnz 00396$
    anl ar6,#0x1f
    clr a
    mov r7,a
00396$:
    mov a,r6
    add a,r6
    mov r6,a
    mov a,r7
    rlc a
    mov r7,a
    mov 0x93,r6
    mov 0x94,r7
    ret
    __endasm;
}

// =====================================================================
// Compare through A (1041a), mask through A (upstream 139b)
// =====================================================================

volatile __xdata uint8_t copy_input, copy_output;

// copy dead on both edges
void test_1041a_dead(void) __naked {
    __asm
    mov r5,a
    cjne r5,#0xff,01028$
    mov 0x90,a
01028$:
    mov r5,#0x55
    mov 0x91,r5
    mov 0x93,a
    mov 0x94,psw
    mov 0x95,dpl
    ret
    __endasm;
}

void test_1041a_bank1(void) __naked __using(1) {
    __asm
    mov r5,a
    cjne r5,#0x7f,01034$
    mov 0x90,a
01034$:
    mov r5,#0x55
    mov 0x91,r5
    mov 0x93,a
    mov 0x94,psw
    mov 0x95,dpl
    ret
    __endasm;
}

// copy read on both edges
void test_1041a_live(void) __naked {
    __asm
    mov r5,a
    cjne r5,#0xff,01026$
    mov 0x90,r5
01026$:
    mov 0x91,r5
    mov 0x93,a
    mov 0x94,psw
    mov 0x95,dpl
    ret
    __endasm;
}

// branch target reads the copy
void test_1041a_target(void) __naked {
    __asm
    mov r5,a
    cjne r5,#0xff,01030$
    mov r5,#0x55
01030$:
    mov 0x91,r5
    mov 0x93,a
    mov 0x94,psw
    mov 0x95,dpl
    ret
    __endasm;
}

// fall-through reads the copy
void test_1041a_fallthrough(void) __naked {
    __asm
    mov r5,a
    cjne r5,#0xff,01032$
    mov 0x90,r5
01032$:
    mov r5,#0x55
    mov 0x91,r5
    mov 0x93,a
    mov 0x94,psw
    mov 0x95,dpl
    ret
    __endasm;
}

// A changes after the copy
void test_1041_changed(void) __naked {
    __asm
    mov r5,a
    inc a
    cjne r5,#0xff,01040$
01040$:
    mov 0x91,r5
    mov 0x93,a
    mov 0x94,psw
    mov 0x95,dpl
    ret
    __endasm;
}

// compare has another entry
void test_1041_entry(void) __naked {
    __asm
    sjmp 01043$
    mov r5,a
01043$:
    cjne r5,#0xff,01042$
01042$:
    mov 0x91,r5
    mov 0x93,a
    mov 0x94,psw
    mov 0x95,dpl
    ret
    __endasm;
}

// location-dependent immediate
void test_1041_location(void) __naked {
    __asm
    mov r5,a
    cjne r5,#<.,01044$
01044$:
    mov 0x91,r5
    mov 0x93,a
    mov 0x94,psw
    mov 0x95,dpl
    ret
    __endasm;
}

// A reloaded from memory before the compare
void test_1041_read(void) __naked {
    __asm
    mov r5,a
    mov dptr,#_copy_input
    movx a,@dptr
    cjne r5,#0xff,01046$
01046$:
    mov 0x91,r5
    mov 0x93,a
    mov 0x94,psw
    mov 0x95,dpl
    ret
    __endasm;
}

// upstream 139b masks through A when A is dead; it is live only through this
// port's notUsed('a'), which must see PSW and P reads
// copy masked, another register masked, copy reloaded into A
void test_139b_pair(void) __naked {
    __asm
    anl psw,#0xe7
    mov r5,a
    anl ar5,#0x07
    anl ar6,#0x03
    mov a,r5
    mov 0x91,r5
    mov 0x92,r6
    mov 0x93,a
    mov 0x94,psw
    mov 0x95,dpl
    ret
    __endasm;
}

void test_139b_bank1(void) __naked __using(1) {
    __asm
    mov psw,#0x08
    mov r5,a
    anl ar5,#0x07
    anl ar6,#0x03
    mov a,r5
    mov 0x91,r5
    mov 0x92,r6
    mov 0x93,a
    mov 0x94,psw
    mov 0x95,dpl
    ret
    __endasm;
}

// PSW read between the masks
void test_139b_psw(void) __naked {
    __asm
    anl psw,#0xe7
    mov r5,a
    anl ar5,#0x07
    mov 0x90,psw
    anl ar6,#0x03
    mov a,r5
    mov 0x91,r5
    mov 0x93,a
    mov 0x94,psw
    mov 0x95,dpl
    ret
    __endasm;
}

// P read between the masks
void test_139b_parity(void) __naked {
    __asm
    anl psw,#0xe7
    mov r5,a
    anl ar5,#0x07
    mov c,p
    anl ar6,#0x03
    mov a,r5
    mov 0x98,c
    mov 0x93,a
    mov 0x94,psw
    mov 0x95,dpl
    ret
    __endasm;
}

// location-counter relative inline asm keeps its layout: the jump lands on the ret
void test_asm_location_ret(void) {
    __asm
    sjmp .+2
    __endasm;
}

// a match must not extend into protected inline asm: "jnz .+5" would land in the middle of mov
void test_asm_location_match(void) {
    if (dbyte)
    {
        __asm
        sjmp .+5
        __endasm;
    }
    dbyte = 5;
}

// the callee of an inline asm call may read r6
void test_asm_call_reads(void) {
    __asm
    mov r6,#5
    lcall _sink
    __endasm;
}

// sentinel
void test_end(void) __naked { __asm ret __endasm; }
