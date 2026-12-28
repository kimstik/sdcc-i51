#include "states.h"

core_state_e core_state_transition(unsigned char **input, unsigned long *counts);
static unsigned char text[] = "123,-.3,+5.12e-09,?,";
static unsigned long counts[NUM_CORE_STATES];

int check(void)
{
    unsigned char *p = text;
    return core_state_transition(&p, counts) == CORE_INT && core_state_transition(&p, counts) == CORE_FLOAT &&
           core_state_transition(&p, counts) == CORE_SCIENTIFIC && core_state_transition(&p, counts) == CORE_INVALID &&
           *p == ',' && counts[CORE_START] == 4 && counts[CORE_S1] == 2 && counts[CORE_S2] == 1 &&
           counts[CORE_INVALID] == 1 && counts[CORE_EXPONENT] == 1;
}
