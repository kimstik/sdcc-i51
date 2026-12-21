#!/usr/bin/env bash
set -euo pipefail
shopt -s nullglob

project=$1

# Called inside the sandbox. Both variants see the same source, working and tool paths.
if [[ ${2:-} == inside ]]; then
  mkdir -p /work/src /work/out/modules
  cp -a /source/. /work/src/
  cd /work/src
  src=$PWD
  out=/work/out
  export PATH="/tools/bin:/usr/bin:/bin" SDCC_HOME=/tools
  test "$(command -v sdcc)" = /tools/bin/sdcc
  /tools/bin/sdcc --version
  : > "$out/status.tsv"

  run() {
    local kind=$1 label=$2
    shift 2
    # Keep the status manifest unambiguous, even for filenames from a public checkout.
    [[ $label != *[$'\t\r\n']* ]]
    status=0
    printf '\n[%s] %s\n' "$kind" "$label"
    "$@" || status=$?
    printf '%s\t%s\t%d\n' "$kind" "$label" "$status" >> "$out/status.tsv"
  }

  compile() {
    local input=$1 module
    shift
    [[ -f $input ]] || return 0
    module=${input#"$src/"}
    module=${module%.c}
    mkdir -p "$(dirname "$out/modules/$module")"
    run unit "$module" /tools/bin/sdcc -c -mmcs51 --fverbose-asm "$@" "$input" -o "$out/modules/$module.rel"
  }

  case "$project" in
    ch55xduino)
      chip_include="$src/ch55xduino/ch55x/variants/ch552"
      test -f "$chip_include/include/ch5xx.h"
      cd ch55xduino/ch55x/cores/ch55xduino
      for f in *.c; do
        compile "$PWD/$f" --model-large --int-long-reent -Ddouble=float -DCH552 -DF_CPU=16000000 -I. -I"$chip_include"
      done
      ;;
    ch554_sdcc)
      for f in examples/*/*.c; do
        compile "$src/$f" --model-small -DFREQ_SYS=12000000 -I"$src/include"
      done
      ;;
    contiki)
      for f in cpu/cc253x/*.c platform/cc2530dk/*.c; do
        compile "$src/$f" --model-large --stack-auto -I. -Icore -Iplatform/cc2530dk -Icpu/cc253x -Icpu/cc253x/cc2530dk
      done
      ;;
    ch55x_jtag)
      run step src make -C src EXTRA_FLAGS='--opt-code-speed --fverbose-asm'
      ;;
    sigrok_fx2lafw)
      run step autogen ./autogen.sh
      if (( status == 0 )); then
        run step configure env SDCC=/tools/bin/sdcc ./configure
        if (( status == 0 )); then run step make make; fi
      fi
      ;;
    ch552_daplink)
      run step software make -C software all
      ;;
    ch552_usb_knob|ch552_usb_oled)
      for d in software/*; do
        if [[ -f $d/makefile ]]; then run step "$d" make -C "$d" all; fi
      done
      ;;
    hml_stc89) run step make make MCU=stc89c52rc all ;;
    hml_8051) run step make make MCU=at89s52 all ;;
    hml_stc12)
      find . -type f -name '*.c' -print0 > /work/source-list
      while IFS= read -r -d '' f; do compile "$src/${f#./}" --model-small -I"$src/inc"; done < /work/source-list
      ;;
    stc_solder_iron)
      compile "$src/src/main.c" --model-small -Isrc
      ;;
    stc_diyclock)
      cd src
      for f in *.c; do compile "$PWD/$f" --model-small --std-c99 -I.; done
      ;;
    fwlib_stc8)
      inc=(-Iinclude -Iinclude/fw_hal -DSTC8H1K08)
      for f in src/*.c; do compile "$src/$f" --model-small --std-c99 "${inc[@]}"; done
      for d in demo/{adc,timer,uart,spi,i2c,iap}; do
        for f in "$d"/*.c; do compile "$src/$f" --model-small --std-c99 "${inc[@]}" -I"$d"; done
      done
      ;;
    8051_examples)
      find . -type f -name '*.c' -print0 > /work/source-list
      while IFS= read -r -d '' f; do
        compile "$src/${f#./}" --model-small --std-c99 -I"$(dirname "$f")"
      done < /work/source-list
      ;;
    hd44780)
      for f in src/*.c examples/*.c; do
        compile "$src/$f" --model-small --std-c99 -Iinc -Isrc
      done
      ;;
    usb_blaster_ch552)
      run step make make EXTRA_FLAGS='--opt-code-speed --fverbose-asm'
      ;;
    *) exit 2 ;;
  esac

  case "$project" in
    ch55x_jtag|sigrok_fx2lafw|ch552_daplink|ch552_usb_knob|ch552_usb_oled|hml_stc89|hml_8051|usb_blaster_ch552)
      cd "$src"
      find . -type f \( -name '*.rel' -o -name '*.asm' \) -print0 > /work/product-list
      while IFS= read -r -d '' f; do
        f=${f#./}
        if [[ ! -e /source/$f && ! -L /source/$f ]]; then
          cp --parents -- "$f" "$out/modules/"
        fi
      done < /work/product-list
      ;;
  esac
  exit 0
fi

case "$project" in
  ch55xduino) repo=DeqingSun/ch55xduino; branch=(--branch ch55xduino) ;;
  ch554_sdcc) repo=Blinkinlabs/ch554_sdcc ;;
  contiki) repo=contiki-os/contiki ;;
  ch55x_jtag) repo=diodep/ch55x_jtag ;;
  sigrok_fx2lafw) repo=sigrokproject/sigrok-firmware-fx2lafw ;;
  ch552_daplink) repo=wagiminator/CH552-DAPLink ;;
  ch552_usb_knob) repo=wagiminator/CH552-USB-Knob ;;
  ch552_usb_oled) repo=wagiminator/CH552-USB-OLED ;;
  hml_stc89) repo=MCU-ZHISHAN-IoT/HML_FwLib_STC89 ;;
  hml_8051) repo=MCU-ZHISHAN-IoT/HML_FwLib_8051 ;;
  hml_stc12) repo=IOsetting/HML_FwLib_STC12 ;;
  stc_solder_iron) repo=atc1441/ATC_stc_solder_iron ;;
  stc_diyclock) repo=zerog2k/stc_diyclock ;;
  fwlib_stc8) repo=IOsetting/FwLib_STC8 ;;
  8051_examples) repo=hungtcs-lab/8051-examples ;;
  hd44780) repo=apachiww/hd44780_for_sdcc_51 ;;
  usb_blaster_ch552) repo=rtek1000/USB-Blaster_CH552 ;;
  *) printf 'Unknown project: %s\n' "$project" >&2; exit 2 ;;
esac

work=$(mktemp -d "$RUNNER_TEMP/jt-pair.XXXXXXXX")
results="$RUNNER_TEMP/pair-results"
mkdir "$results" "$work/source"
export GIT_TERMINAL_PROMPT=0 GIT_LFS_SKIP_SMUDGE=1 GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
url="https://github.com/$repo.git"
git -c credential.helper= clone --depth 1 "${branch[@]}" -- "$url" "$work/checkout" > "$results/checkout.log" 2>&1
printf '%s\t%s\n' "$url" "$(git -C "$work/checkout" rev-parse --verify HEAD)" > "$results/source.tsv"
if [[ $project == ch55x_jtag ]]; then
  # Use the recorded gitlink, but do not run a checkout-provided submodule URL or update command.
  url=https://github.com/Blinkinlabs/ch554_sdcc.git
  sha=$(git -C "$work/checkout" rev-parse --verify HEAD:ch554_sdcc)
  [[ $sha =~ ^[0-9a-f]{40}$ ]]
  sub="$work/checkout/ch554_sdcc"
  {
    git init --quiet "$sub"
    git -C "$sub" -c credential.helper= fetch --depth 1 "$url" "$sha"
    git -C "$sub" checkout --detach "$sha"
  } >> "$results/checkout.log" 2>&1
  printf '%s\t%s\n' "$url" "$sha" >> "$results/source.tsv"
fi
tar --exclude=.git -C "$work/checkout" -cf - . | tar -C "$work/source" -xf -

for variant in baseline genAnd bit51 both; do
  tools="$work/$variant-tools"
  build="$work/$variant"
  mkdir "$tools" "$build"
  tar -C "$tools" -xzf "$RUNNER_TEMP/toolchains/$variant.tar.gz"
  rc=0
  timeout --signal=TERM --kill-after=10s 8m docker run --rm \
    --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 256 --memory 3g --cpus 2 --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,nosuid,nodev,size=512m --env HOME=/tmp \
    --mount "type=bind,src=$work/source,dst=/source,readonly" \
    --mount "type=bind,src=$tools,dst=/tools,readonly" \
    --mount "type=bind,src=$build,dst=/work" \
    --mount "type=bind,src=$PWD/ci/run-project-pair.sh,dst=/recipe.sh,readonly" \
    jt-public bash /recipe.sh "$project" inside > "$results/$variant.log" 2>&1 || rc=$?
  printf '%d\n' "$rc" > "$results/$variant.exit"
done

# Compare on the host with trusted code; only regular files are copied into the upload directory.
python3 -I ci/compare-project.py "$project" "$work" "$results"
