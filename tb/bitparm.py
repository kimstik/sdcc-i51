#!/usr/bin/env python3

# A reentrant function gets its bit parameters in bits[0..7]. The write of
# such a bit before the call must survive the dead store removal.

import pathlib
import sys

import sim

SOURCE = """
__data __at (0x30) unsigned char result[6];
volatile unsigned char in, got;
void take_bit(__bit b) __reentrant { got = b; }
void take_bits(__bit a, __bit b) __reentrant { got = a * 2 + b; }
void call_bit(unsigned char x) { take_bit(x & 4); got |= 0x10; }
void tail_bit(unsigned char x) { take_bit(x & 4); }
void tail_bits(unsigned char x) { take_bits(x & 1, x & 2); }
void main(void)
{
  in = 4; call_bit(in); result[0] = got;
  in = 0; call_bit(in); result[1] = got;
  in = 4; tail_bit(in); result[2] = got;
  in = 0; tail_bit(in); result[3] = got;
  in = 1; tail_bits(in); result[4] = got;
  in = 2; tail_bits(in); result[5] = got;
}
"""

EXPECTED = [0x11, 0x10, 1, 0, 2, 1]


def main():
    compiler = str(pathlib.Path(sys.argv[1]).resolve())
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else 'tb/tmp/bitparm')
    iram = sim.run(compiler, out, 'bitparm', SOURCE)
    result = [iram[0x30 + i] for i in range(len(EXPECTED))]
    ok = result == EXPECTED
    print(f'{"PASS" if ok else "FAIL"} bit parameters: {result} expected {EXPECTED}')
    return not ok


if __name__ == '__main__':
    sys.exit(main())
