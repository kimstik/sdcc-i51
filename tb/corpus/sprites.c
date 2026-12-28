#include "stdcbench.h"

static volatile int failed;
void stdcbench_error(const char *message)
{
    (void)message;
    failed = 1;
}

extern unsigned char spm_sprites_list[20];
void c90base_isort(void);

int check(void)
{
    c90base_isort();
    return !failed && spm_sprites_list[0] == 15 && spm_sprites_list[2] == 2 && spm_sprites_list[19] == 4;
}
