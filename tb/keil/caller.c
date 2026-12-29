/* C51: link inc16.a51 and sub16.a51 with SMALL, REGPARMS and bank 0.
   SDCC: keil.py supplies the wrappers and runs until main returns. */
#ifdef __SDCC
volatile __data __at (0x30) unsigned char result[9];
volatile __data __at (0x3a) unsigned int input;
volatile __data __at (0x3c) unsigned int rhs;
volatile __data __at (0x3e) unsigned int mask;
#else
extern unsigned int keil_inc16(unsigned int);
extern unsigned int keil_sub16(unsigned int, unsigned int);
extern unsigned int keil_subxor16(unsigned int, unsigned int, unsigned int);

volatile unsigned char data result[9] _at_ 0x30;
volatile unsigned int data input _at_ 0x3a;
volatile unsigned int data rhs _at_ 0x3c;
volatile unsigned int data mask _at_ 0x3e;
#endif

void main(void)
{
    input = 0x127e;
    result[0] = keil_inc16(input) == 0x127f;
    input = 0x12ff;
    result[1] = keil_inc16(input) == 0x1300;
    input = 0xffff;
    result[2] = keil_inc16(input) == 0;

    input = 0x7654;
    rhs = 0x1234;
    result[3] = keil_sub16(input, rhs) == 0x6420;
    mask = 0xabcd;
    result[6] = keil_subxor16(input, rhs, mask) == 0xcfed;
    input = 0x2300;
    rhs = 0x0101;
    result[4] = keil_sub16(input, rhs) == 0x21ff;
    mask = 0x4567;
    result[7] = keil_subxor16(input, rhs, mask) == 0x6498;
    input = 0x0011;
    rhs = 0x8234;
    result[5] = keil_sub16(input, rhs) == 0x7ddd;
    mask = 0x5a5a;
    result[8] = keil_subxor16(input, rhs, mask) == 0x2787;
#ifndef __SDCC
    for (;;);
#endif
}
