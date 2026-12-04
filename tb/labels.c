// A rejected peephole match must not change label reference counts.
// In the huge model rule 271 is rejected by notUsed('a'); before the guard
// order fix this removed the live label 00104$ and sdas8051 failed.
unsigned short f(void) { return 0xff00; }
unsigned short g(void) { return f() ? 1 : 0; }
