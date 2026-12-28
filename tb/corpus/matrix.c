#include "stdcbench.h"

static volatile int failed;
void stdcbench_error(const char *message)
{
    (void)message;
    failed = 1;
}

union stdcbench_buffer stdcbench_buffer;
void c90base_immul(void);

int check(void)
{
    int *v = stdcbench_buffer.signed_int + 8;
    c90base_immul();
    return !failed && v[0] == -48 && v[1] == 2 && v[2] == -4 && v[3] == 1;
}
