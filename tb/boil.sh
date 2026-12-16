#!/usr/bin/env bash
set -e -o pipefail

PROJECT="$1"
OUTDIR="results/$PROJECT"
mkdir -p "$OUTDIR"
ABS_OUTDIR=$(realpath "$OUTDIR")
SAFE_REGBANK="ch55xduino ch554_sdcc ch55x_jtag sigrok_fx2lafw ch552_daplink ch552_usb_knob ch552_usb_oled usb_blaster_ch552"
if [[ "$2" != "baseline" ]] && echo "$SAFE_REGBANK" | grep -qw "$PROJECT"; then
  export SDCC_EXTRA_FLAGS="--fixed-regbank"
fi
collect_sdcc() {
  find "$1" ${2:+"-maxdepth" "$2"} -type f \
    \( -name "*.asm" -o -name "*.lst" -o -name "*.rel" -o -name "*.sym" \
    -o -name "*.ihx" -o -name "*.hex" -o -name "*.map" -o -name "*.mem" \
    -o -name "*.lk" -o -name "*.noi" -o -name "*.dumpcustom*" \) \
    -exec cp {} "$ABS_OUTDIR/" \;
}
case "$PROJECT" in
  ch55xduino)
    git clone --depth 1 --branch ch55xduino https://github.com/DeqingSun/ch55xduino.git
    CORES=ch55xduino/ch55xduino/ch55x/cores/ch55xduino
    ABS_CORES=$(realpath "$CORES")
    CHIP_INC=$(find ch55xduino -name "ch5xx.h" -printf "%h\n" 2>/dev/null | xargs -I{} dirname {} | head -1)
    echo "ch5xx.h include parent: ${CHIP_INC:-(not found)}"
    cd "$ABS_CORES"
    for f in *.c; do
      [ -f "$f" ] || continue
      sdcc -c -mmcs51 --model-large --int-long-reent --fverbose-asm \
        -Ddouble=float -DCH552 -DF_CPU=16000000 \
        -I. ${CHIP_INC:+-I"$CHIP_INC"} "$f" || true
    done
    collect_sdcc . 1
    cd -
    ;;
  ch554_sdcc)
    git clone --depth 1 https://github.com/Blinkinlabs/ch554_sdcc.git
    ABS_INCDIR=$(realpath ch554_sdcc/include)
    for d in ch554_sdcc/examples/*/; do
      [ -d "$d" ] || continue
      name=$(basename "$d")
      for f in "$d"*.c; do
        [ -f "$f" ] || continue
        base=$(basename "$f" .c)
        cp "$f" "$ABS_OUTDIR/${name}__${base}.c"
        cd "$ABS_OUTDIR"
        sdcc -c -mmcs51 --model-small --fverbose-asm \
          -DFREQ_SYS=12000000 \
          -I"$ABS_INCDIR" \
          "${name}__${base}.c" || true
        rm -f "${name}__${base}.c"
        cd -
      done
    done
    ;;
  contiki)
    git clone --depth 1 https://github.com/contiki-os/contiki.git
    ABS_CTK=$(realpath contiki)
    INC="-I$ABS_CTK -I$ABS_CTK/core -I$ABS_CTK/platform/cc2530dk -I$ABS_CTK/cpu/cc253x -I$ABS_CTK/cpu/cc253x/cc2530dk"
    cd "$ABS_OUTDIR"
    for f in \
      "$ABS_CTK"/cpu/cc253x/*.c \
      "$ABS_CTK"/platform/cc2530dk/*.c; do
      [ -f "$f" ] || continue
      sdcc -c -mmcs51 --model-large --stack-auto --fverbose-asm $INC "$f" 2>/dev/null || true
    done
    rm -f "$ABS_OUTDIR"/*.c
    cd -
    ;;
  ch55x_jtag)
    git clone --recurse-submodules --depth 1 https://github.com/diodep/ch55x_jtag.git
    cd ch55x_jtag/src
    make EXTRA_FLAGS="--opt-code-speed --fverbose-asm" || true
    collect_sdcc . 1
    cd ../..
    ;;
  sigrok_fx2lafw)
    git clone --recurse-submodules --depth 1 https://github.com/sigrokproject/sigrok-firmware-fx2lafw.git
    cd sigrok-firmware-fx2lafw
    ./autogen.sh
    ./configure
    make || true
    collect_sdcc .
    cd ..
    ;;
  ch552_daplink)
    git clone --depth 1 https://github.com/wagiminator/CH552-DAPLink.git
    cd CH552-DAPLink/software
    make all || true
    collect_sdcc . 2
    cd ../..
    ;;
  ch552_usb_knob)
    git clone --depth 1 https://github.com/wagiminator/CH552-USB-Knob.git
    for d in CH552-USB-Knob/software/*/; do
      [ -f "$d/makefile" ] || continue
      cd "$d"
      make all || true
      collect_sdcc . 2
      cd -
    done
    ;;
  ch552_usb_oled)
    git clone --depth 1 https://github.com/wagiminator/CH552-USB-OLED.git
    for d in CH552-USB-OLED/software/*/; do
      [ -f "$d/makefile" ] || continue
      cd "$d"
      make all || true
      collect_sdcc . 2
      cd -
    done
    ;;
  hml_stc89)
    git clone --depth 1 https://github.com/MCU-ZHISHAN-IoT/HML_FwLib_STC89.git
    cd HML_FwLib_STC89
    make MCU=stc89c52rc all || true
    collect_sdcc .
    cd ..
    ;;
  hml_8051)
    git clone --depth 1 https://github.com/MCU-ZHISHAN-IoT/HML_FwLib_8051.git
    cd HML_FwLib_8051
    make MCU=at89s52 all || true
    collect_sdcc .
    cd ..
    ;;
  hml_stc12)
    git clone --depth 1 https://github.com/IOsetting/HML_FwLib_STC12.git
    ABS_REPO=$(realpath HML_FwLib_STC12)
    cd "$ABS_OUTDIR"
    find "$ABS_REPO" -name "*.c" | while read f; do
      sdcc -c -mmcs51 --model-small --fverbose-asm -I"$ABS_REPO/inc" "$f" 2>/dev/null || true
    done
    rm -f "$ABS_OUTDIR"/*.c
    cd -
    ;;
  stc_solder_iron)
    git clone --depth 1 https://github.com/atc1441/ATC_stc_solder_iron.git
    cd ATC_stc_solder_iron
    sdcc -c -mmcs51 --model-small --fverbose-asm -Isrc src/main.c 2>/dev/null || true
    collect_sdcc . 1
    cd ..
    ;;
  stc_diyclock)
    git clone --depth 1 https://github.com/zerog2k/stc_diyclock.git
    cd stc_diyclock/src
    for f in *.c; do sdcc -c -mmcs51 --model-small --std-c99 -I. "$f" 2>/dev/null || true; done
    collect_sdcc . 1
    cd ../..
    ;;
  fwlib_stc8)
    git clone --depth 1 https://github.com/IOsetting/FwLib_STC8.git
    cd FwLib_STC8
    INCS="-Iinclude -Iinclude/fw_hal -DSTC8H1K08"
    for f in src/*.c; do sdcc -c -mmcs51 --model-small --std-c99 $INCS "$f" 2>/dev/null || true; done
    for d in demo/adc demo/timer demo/uart demo/spi demo/i2c demo/iap; do
      for f in "$d"/*.c; do [ -f "$f" ] && sdcc -c -mmcs51 --model-small --std-c99 $INCS -I"$d" "$f" 2>/dev/null || true; done
    done
    collect_sdcc . 2
    cd ..
    ;;
  8051_examples)
    git clone --depth 1 https://github.com/hungtcs-lab/8051-examples.git
    cd 8051-examples
    find . -name '*.c' | while read f; do
      d=$(dirname "$f")
      sdcc -c -mmcs51 --model-small --std-c99 -I"$d" "$f" 2>/dev/null || true
    done
    collect_sdcc . 4
    cd ..
    ;;
  hd44780)
    git clone --depth 1 https://github.com/apachiww/hd44780_for_sdcc_51.git
    cd hd44780_for_sdcc_51
    for f in src/*.c examples/*.c; do
      [ -f "$f" ] && sdcc -c -mmcs51 --model-small --std-c99 -Iinc -Isrc "$f" 2>/dev/null || true
    done
    collect_sdcc . 2
    cd ..
    ;;
  usb_blaster_ch552)
    git clone --depth 1 https://github.com/rtek1000/USB-Blaster_CH552.git
    cd USB-Blaster_CH552
    make EXTRA_FLAGS="--opt-code-speed --fverbose-asm" || true
    collect_sdcc . 1
    cd ..
    ;;
esac
echo "$PROJECT: $(ls "$OUTDIR"/* 2>/dev/null | wc -l) files"
