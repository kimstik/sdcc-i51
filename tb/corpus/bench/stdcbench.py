"""stdcbench 0.8: the upstream SDCC C8051 selection, timed on a 12 MHz 8052."""

import tarfile


# Timer 2 reloads every 1000 machine cycles. Keep the stock eight-second loop.
PORT = '''
#include <8052.h>
#include "stdcbench.h"

void start_time(void);
void stop_time(void);
static volatile unsigned long milliseconds;
static volatile unsigned char failed;
volatile __xdata __at (0xfff1) unsigned long score;

void tick(void) __interrupt (5)
{
    TF2 = 0;
    ++milliseconds;
}

stdcbench_clock_t stdcbench_clock(void) __critical
{
    return milliseconds;
}

void stdcbench_error(const char *message)
{
    (void)message;
    failed = 1;
}

unsigned char bench(void)
{
    T2CON = 0;
    TH2 = RCAP2H = 0xfc;
    TL2 = RCAP2L = 0x18;
    ET2 = EA = 1;
    TR2 = 1;
    start_time();
    score = stdcbench();
    stop_time();
    TR2 = 0;
    return !failed && milliseconds >= 8000 && score && score == c90base_score;
}
'''


def prepare(cache, revision):
    with tarfile.open(cache / 'stdcbench.tar.gz') as archive:
        def read(name):
            return archive.extractfile(f'stdcbench-{revision}/{name}').read().decode()

        makefile = read('examples/Makefile.SDCC-C8051')
        names = makefile.split('SOURCES = ', 1)[1].splitlines()[0].split()
        flags = ['--stack-auto', '--opt-code-speed', '--max-allocs-per-node', '10000']
        if makefile.split('CC = ', 1)[1].splitlines()[0].split() != ['sdcc', '-mmcs51', '--model-large', *flags]:
            raise ValueError('unexpected SDCC-C8051 options')
        files = {name: read(name) for name in [*names, 'stdcbench.h', 'c90base-huffman.h', 'c90lib-htab.h', 'c90lib-peep.h']
                 if name != 'portme.c'}
        files['portme.h'] = read('examples/portme.h.SDCC-C8051')
    files['portme.c'] = PORT
    return 'large', files, flags, None
