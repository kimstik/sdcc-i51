extern volatile unsigned char pins;
char key_check(void);

int check(void)
{
    unsigned char i;
    pins = 255;
    if (key_check())
        return 0;
    for (i = 0; i < 16; ++i) {
        pins = ~((16u << (i / 4)) | (1u << (i % 4)));
        if (key_check() != "0123456789ABCDEF"[i])
            return 0;
    }
    pins = 0x7c;
    return !key_check();
}
