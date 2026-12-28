# mcs51 generator proof of concept

## Boundary

The pipeline enters at `mcs51_assignRegisters` → `gen51Code`, with allocation complete. C still generates all code. Lean receives a per-function snapshot and either generates the entire function or refuses it with a precise reason. The expected C output is an oracle for the comparison driver, not a code-generator input.

## What crosses the boundary

The r17431 interface inventory (75 external macros, 84 external functions) falls into these groups. Source anchors below refer to the patched version where behavior differs.

| Group | Inputs and dependencies |
| ----- | ----------------------- |
| iCode | `IC_LEFT`, `IC_RIGHT`, `IC_RESULT` and special views (`IC_COND`, jump table and labels); order, opcode, key, sequence, generated/parm-push/bank-saved state, argument register, used/live register masks. `ifxForOp` scans forward across IPOP and reads operand identity and live ranges. `resultRemat` skips rematerializable definitions, not pointer stores. |
| Operands | Symbol, literal or type; identity/key and address flag; `operandType`, `getSize`, volatile/far-space predicates, literal target bytes and value information. Address operands are not equivalent to loaded values. |
| Symbols and allocation | Name/rname, storage map and absolute address, stack/xstack/addressing flags, spill state and spill location, assigned register IDs, condition/accumulator/return-only allocation, rematerialization instruction, reg-use bitsets and live intervals. |
| Types | `DCL_TYPE`/`PTR_TYPE`, `SPEC_*`, `FUNC_*`: type-chain links, size, pointer kind, qualifiers, specifier and bitfield details, aggregate and function ABI flags, parameter chains, register bank and return type. |
| Options | Stack-auto/xstack/frame pointer, code speed/size/side-channel settings, fixed bank, short calls/jumps, excluded registers, asm comments/debug options. The first slice accepts only the option combinations for which its branches are implemented. |
| Generator state | `rbank` persists and controls emitted register equates. `genFunction` initializes the frame counters in `_G`; further paths mutate pushed/offset state, `_G.currentFunc`, R0/R1 saves, B/ACC usage and the SEND set. `aopForSym`/`aopOp` allocate and share `asmop` objects on symbols/operands; `freeAsmop` manages their lifetime and may itself emit code. Code generation marks iCodes generated and may change register masks and ISR bookkeeping. |
| Output and tracking | `emitcode` formats ASxxxx templates, `emit_raw` calls the tracker before appending to `genLine`, and `printLine` indents instructions but not comments or labels. The patched bank tracker initializes function bank facts in `mcs51BankBegin`; it also reads register aliases and absolute symbol addresses. `rtrackUpdate` can replace or drop lines even with `--no-peep`. The first slice tracks only the generated forms it handles and refuses others; it does not bypass the C tracker. |

## Snapshot and comparison

Versioned JSON Lines, one line per function. Lean's bundled `Lean.Data.Json` reads it without dependencies. The dump captures the function metadata, options and incoming register facts, then the ordered iCode with tagged operands. Allocation, type/storage traits, literal bytes, and register and label IDs are serialized by value, never as pointers. The first schema carries the fields needed by the implemented cases and enough tags to reject the rest. A complete port will need indexed symbol, operand, type and rematerialization tables to preserve sharing and links; it must also carry exact bank alias, label allocation and value tracking state for the paths that read them.

CI uses `--no-peep --no-c-code-in-asm` and suppresses debug/verbose output. At the end of `gen51Code`, C writes the bytes produced by `printLine` for the function as the separate `expect` field. `mcs51_dropUnusedSpills` only changes spill allocation requirements; it does not change the function lines. Module-level directives, the allocation listing printed directly by `printAllocInfo`, object allocation and data initializers are not in the comparison. The Lean executable takes only the decoded input, emits the same function bytes, and its CLI compares them with `expect`. A claimed function mismatch is a CI failure, not an unsupported case.

## First slice and later work

The first slice covers ordinary bank-0 functions without a stack frame, the FUNCTION/ENDFUNCTION pair, RETURN, LABEL/GOTO, simple ASSIGN forms and selected parameter receives. It follows the branch order of `genFunction`, `genRet`, `genAssign` and their helpers. Use the unsupported histogram to choose what to add next.

Snapshot v2 adds the `SEND` source and `CALL` facts: named target, first formal size and ABI exclusions. A direct `void` call can consume no argument or one adjacent `SEND` for argument 1, with matching formal, source and allocation sizes of 1–3 bytes. `SEND`, `RECEIVE` and `RETURN` share the ABI register order and `genMove`. A fourth argument byte goes through `A`, where `cheapMove` can use `valinfo` not present in the snapshot. Calls requiring register saves, a bank switch, stack cleanup or a result move are outside this slice. Ordinary `lcall` invalidates tracked values; the three helpers with special tracker effects are rejected.

`lean/calls.c` is compared separately from the coverage corpus. CI checks both matching functions and specific refusals, then changes a callee name only in the input and requires a mismatch against the original C output.

Online rtrack handling is part of this slice; general rtrack (aliases, DPTR, arithmetic, inline barriers) and peephole retracking are later work. Peephole rules and proofs require modeling line flags, protected inline assembly, and rule predicates. Moving the boundary earlier to include `ralloc.c` requires modeling live ranges, spill allocation and writes back to shared SDCC frontend state, not just register numbers.
