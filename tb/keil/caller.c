/* C51: link inc16.a51 and sub16.a51 with SMALL, REGPARMS and bank 0.
   SDCC: keil.py supplies the wrappers and runs until main returns. */
#ifdef __SDCC
volatile __data __at (0x30) unsigned char result[6];
volatile __data __at (0x36) unsigned int input;
volatile __data __at (0x38) unsigned int rhs;
#else
extern unsigned int keil_inc16(unsigned int);
extern unsigned int keil_sub16(unsigned int, unsigned int);

volatile unsigned char data result[6] _at_ 0x30;
volatile unsigned int data input _at_ 0x36;
volatile unsigned int data rhs _at_ 0x38;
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
    input = 0x2300;
    rhs = 0x0101;
    result[4] = keil_sub16(input, rhs) == 0x21ff;
    input = 0x0011;
    rhs = 0x8234;
    result[5] = keil_sub16(input, rhs) == 0x7ddd;
#ifndef __SDCC
    for (;;);
#endif
}
