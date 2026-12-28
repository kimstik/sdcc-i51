extern volatile unsigned char SBUF, TH1, CKDIV, PWM0L, PWM1L, PWM2L;
extern volatile __bit RI, SM0, LOAD;
extern __xdata unsigned char buffer[513];
extern int currentIndex;
void SerialPort0_ISR(void);

int check(void)
{
    unsigned i;
    SM0 = RI = 1;
    SerialPort0_ISR();
    if (SM0 || RI || currentIndex || CKDIV != 1 || TH1 != 254)
        return 0;
    for (i = 0; i <= 512; ++i) {
        if (LOAD)
            return 0;
        SBUF = i ^ (i >> 8);
        SerialPort0_ISR();
    }
    SBUF = 99;
    SerialPort0_ISR();
    for (i = 0; i <= 512; ++i)
        if (buffer[i] != (unsigned char)(i ^ (i >> 8)))
            return 0;
    return currentIndex == -1 && LOAD && PWM0L == 254 && PWM1L == 253 && PWM2L == 252 && CKDIV == 3 && TH1 == 255;
}
