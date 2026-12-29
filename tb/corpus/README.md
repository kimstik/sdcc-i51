# MCS51 corpus

The `corpus` job on `corpus-next` downloads pinned sources into the build directory, checks SHA-256 before adapting them, and uploads only CSV files. Both patch series include their extensions. Neither appends `peep_mcs51.def`.

| File | Before → after | What is measured |
|---|---|---|
| `corpus/sizes.csv` | 8f1862e → current | CSEG for each of 16 objects in ten checked kernels; static IRAM and XRAM per linked image. Do not sum the repeated RAM columns. |
| `speed/speed.csv` | Stock r17514 → current | Dhrystone 2.1, CoreMark, stdcbench 0.8 and all 19 Embench-IoT programs. Each pair uses the same sources, flags, stock runtime and uCsim 8052 at 12 MHz. |
| `tracker/speed.csv` | 8f1862e → current | Same workloads and inputs, with the pre-tracker compiler as reference. The current IHX files must match those of the stock comparison byte for byte. |

`cseg` is the sum for the workload objects, including port code but excluding `check.c` and library objects. `rom` is the linker's complete ROM count. `ticks` counts oscillator clocks between entry to `start_time` and `stop_time`, not host time or machine cycles. `peak_sp` is the highest SP reported by uCsim over the whole run, not bytes allocated or proof against stack wrap. Verification and return to startup are required before reporting a measurement. The job fails on a broken image. Its summary reports time and ROM changes per workload, including regressions even when all images pass.

`per_sec_per_MHz` is `iterations * 1000000 / ticks`. Dhrystone runs 100 iterations; CoreMark runs two iterations with 2 KB and performance seeds. Embench runs one workload per program, without warmup or reference normalization. stdcbench uses the SDCC-C8051 C90BASE selection and flags, with Timer 2 replacing the board clock. Its time-based loop reports `C90BASE_score` instead of a fixed iteration count. These are compiler comparisons, not official benchmark scores. Compare times only for the same workload and port.

The adapters in `bench/` handle 16-bit `int`, address spaces and the 256-byte IRAM limit. In particular, `nsichneu` groups its 126 transitions into nine functions; WikiSort uses the cached path for all nine 400-item arrays, checked for stable order in a separate run. The simulator does not model a specific board.

For `legacy`, `run.py` takes `_divulong.c` and `_mullong.c` from SDCC r4735 and checks the adapted files against the SHA-256 hashes of `testbench/sdcc-divulong.c` and `testbench/sdcc-mullong.c` from the STM8 wiki's `testbench.tar.gz` (SHA-256 `08650d39f7a35b257cbc2b05d1c14fc9312887ca62a67027131dd1c90306ef85`). Both files retain their LGPL-2.0-or-later notices. To refresh an old input cache, run `run.py` once without `INPUTS`; the archive is no longer needed.

For local runs see the command lines in `run.py` and `speed.py`. Put the stock assembler, linker and preprocessor on `PATH`; use a fresh output directory. The library root must contain `mcs51-small`, `mcs51-large` and `mcs51-large-stack-auto` (use `device/lib/build`, not the installed subset). To repeat a subset offline, pass the previous `speed/inputs` directory followed by case names to `speed.py`.
