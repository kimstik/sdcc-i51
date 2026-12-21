#!/usr/bin/env bash
set -euo pipefail
suite=$1
installed="$RUNNER_TEMP/installed"
export PATH="$installed/bin:$PATH" SDCC_HOME="$installed"
lib="$installed/share/sdcc/lib/$PORT_NAME"
test -s "$lib/mcs51.lib"
sha256sum "$installed/bin/sdcc"
args=()
summary="support/regression/results/$PORT_NAME.sum"
if [[ $suite == extra ]]; then
  test -s support/regression/tests/mcs51-bit-bool.c
  args+=(TEST_STEMS=tst_mcs51-bit-bool)
  # Never reuse the stock summary when changing the test list.
  if [[ -f $summary ]]; then mv "$summary" "$summary.stock"; fi
fi
make -C support/regression -j2 "test-$PORT_NAME" SDCC="$installed/bin/sdcc" \
  EMU="$installed/bin/ucsim_51" LIBDIR="$lib" "${args[@]}" 2>&1 | tee "$RUNNER_TEMP/$suite.log"
cp "$summary" "$RUNNER_TEMP/$suite.sum"
cat "$summary" >> "$GITHUB_STEP_SUMMARY"
# Upstream make can return zero even if a test failed.
grep -Eq "^Summary for '$PORT_NAME'[[:space:]]*:[[:space:]]+0 failures,[[:space:]]+[1-9][0-9]* tests,[[:space:]]+[1-9][0-9]* test cases," "$summary"
if [[ $suite == extra ]]; then
  grep -Eq '^--- Summary:[[:space:]]*0/8/1:' "support/regression/results/$PORT_NAME/tst_mcs51-bit-bool.out"
  grep -Eq '0 failures,[[:space:]]+8 tests,[[:space:]]+1 test cases?,' "$summary"
else
  grep -Eq '[[:digit:]]{4,} test cases,' "$summary"
fi
