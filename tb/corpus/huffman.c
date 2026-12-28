#include "stdcbench.h"

static volatile int failed;
void stdcbench_error(const char *message)
{
    (void)message;
    failed = 1;
}

union stdcbench_buffer stdcbench_buffer;
void c90base_compression(void);

int check(void)
{
    unsigned i, weighted = 0;
    unsigned long sum = 0;
    c90base_compression();
    // Independent reference for the decoded 768-byte block, besides the upstream comparison.
    for (i = 0; i < 768; ++i) {
        sum += stdcbench_buffer.unsigned_char[i];
        weighted += (i + 1) * stdcbench_buffer.unsigned_char[i];
    }
    return !failed && sum == 73574UL && weighted == 46054u;
}
