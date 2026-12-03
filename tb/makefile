CC = $(SDCC_HOME)/bin/sdcc
CFLAGS = -mmcs51 --peep-asm --fverbose-asm
BUILD = tmp

.PHONY: all compile flags cast clean

all: $(BUILD)/tests.asm flags cast
	@bash check.sh $<

compile: $(BUILD)/tests.asm

flags:
	python3 flags.py $(CC) $(BUILD)/flags
	python3 isr.py $(CC) $(BUILD)/flags/isr

cast:
	python3 cast.py $(CC) $(BUILD)/cast
	$(SDCC_HOME)/bin/sdas8051 -plosgff $(BUILD)/cast/cast.asm

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/tests.asm: tests.c tests.def | $(BUILD)
	$(CC) $(CFLAGS) --peep-file tests.def -S -o $@ $<

clean:
	rm -rf $(BUILD)
