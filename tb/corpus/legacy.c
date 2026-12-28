long _mullong(long, long);
unsigned long _divulong(unsigned long, unsigned long);

int check(void)
{
    return _mullong(0x1234L, 0x2345L) == 0x02820404L &&
           (unsigned long)_mullong(0x20212223L, 0x24252627L) == 0xab2c6555UL &&
           _divulong(0xfedcba98UL, 0x321UL) == 0x51743fUL &&
           _divulong(0x7fffffffUL, 0xfffeUL) == 0x8001UL && _divulong(0, 1) == 0;
}
