CC = $(SDCC_HOME)/bin/sdcc
CFLAGS = -mmcs51 --peep-asm --fverbose-asm
BUILD = tmp

.PHONY: all compile flags cast shift retrack labels clean

all: $(BUILD)/tests.asm flags cast shift retrack labels
	@bash check.sh $<

compile: $(BUILD)/tests.asm

flags:
	python3 flags.py $(CC) $(BUILD)/flags
	python3 isr.py $(CC) $(BUILD)/flags/isr

cast:
	python3 cast.py $(CC) $(BUILD)/cast
	$(SDCC_HOME)/bin/sdas8051 -plosgff $(BUILD)/cast/cast.asm

shift:
	python3 shift.py $(CC) $(BUILD)/shift
	$(SDCC_HOME)/bin/sdas8051 -plosgff $(BUILD)/shift/default.asm
	$(SDCC_HOME)/bin/sdas8051 -plosgff $(BUILD)/shift/no-middle-prop.asm

retrack:
	python3 retrack.py $(CC) $(BUILD)/retrack
	$(SDCC_HOME)/bin/sdas8051 -plosgff $(BUILD)/retrack/retrack.asm

labels: | $(BUILD)
	$(CC) -mmcs51 --model-huge -S -o $(BUILD)/labels.asm labels.c
	$(SDCC_HOME)/bin/sdas8051 -plosgff $(BUILD)/labels.asm

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/tests.asm: tests.c tests.def | $(BUILD)
	$(CC) $(CFLAGS) --peep-file tests.def -S -o $@ $<

clean:
	rm -rf $(BUILD)
