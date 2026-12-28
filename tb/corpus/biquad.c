#include <stdint.h>

extern __xdata volatile uint16_t in[64], out[64];
extern uint16_t z1, z2;
void filter(void);

int check(void)
{
    unsigned i, sum = 0, weighted = 0;
    // Nonzero initial state also exercises the low bits of both feedback terms.
    z1 = 123;
    z2 = 77;
    for (i = 0; i < 64; ++i)
        in[i] = i * 257u + 9;
    filter();
    for (i = 0; i < 64; ++i) {
        sum += out[i];
        weighted += out[i] * (i + 1);
    }
    return sum == 46888u && weighted == 20401u && z1 == 49152u && !z2;
}
