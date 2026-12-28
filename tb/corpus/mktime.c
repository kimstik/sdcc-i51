extern volatile unsigned long out;
void foo(int);
void bar(const int *);

int check(void)
{
    int hour = 23;

    foo(69);
    if (out != 0xfffffe93UL) return 0;
    foo(70);
    if (out != 0) return 0;
    foo(32767);
    if (out != 0x00b61ac5UL) return 0;
    foo(-32698); // Lowest input for which x - 70 fits in a 16-bit int.
    if (out != 0xff498000UL) return 0;

    bar(&hour);
    if (out != 82800UL) return 0;
    hour = 256;
    bar(&hour);
    if (out != 921600UL) return 0;
    hour = -1;
    bar(&hour);
    return out == 0xfffff1f0UL;
}
