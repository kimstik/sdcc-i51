// tests.c - Peephole rule testbench for MCS51
//
// Each function contains a pattern that should or should not be optimized
// by peep_mcs51.def rules. Compile with --peep-asm so inline asm is visible.
//
// Compile: sdcc -mmcs51 --peep-asm --peep-file peep_mcs51.def -S -o tb/tmp/tests.asm tb/tests.c
// Verify:  bash tb/check.sh tb/tmp/tests.asm

// helpers
_Noreturn void boot_vec(void) __naked { __asm ljmp 0x3800 __endasm; }

// =====================================================================
// SHOULD FIRE - rule must optimize
// =====================================================================

// 01: rule 1013 - consecutive zero-load -> clr a / mov Rn,a
void test_1013_zero_pair(void) __naked {
    __asm
    mov  r0,#0x00
    mov  r1,#0x00
00011$:
    mov  0x80,r0
    mov  0x81,r1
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
    ret
00023$:
    mov  0x81,r0
    ret
    __endasm;
}

// 03: rule 1009 - dead zero-extend OR
void test_1009_zero_extend(void) __naked {
    __asm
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

void test_1023_dead(void) __naked {
    __asm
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
    mov a,r4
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
    mov a,r4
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
    mov a,r4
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
    mov a,r4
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
    mov a,r4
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

// sentinel
void test_end(void) __naked { __asm ret __endasm; }
