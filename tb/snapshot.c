#include <stdint.h>
#include <limits.h>

volatile uint32_t dividend = 0x12345678UL;
volatile uint16_t divisor = 37;
volatile uint32_t quotient;

void main(void) {
    quotient = dividend / divisor;
    while (1) {
        quotient += CHAR_BIT;
    }
}
