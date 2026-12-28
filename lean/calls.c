extern unsigned char sample;
extern void pulse(void);
extern void write8(unsigned char);
extern void write16(unsigned int);
extern void write32(unsigned long);
extern void other_bank(void) __using(1);
extern unsigned char read8(void);

// An ordinary call invalidates the previous argument, even when the literal repeats.
void call_chain(void) { pulse(); write8(0xa5); write8(0xa5); write16(0x1234); write8(sample); pulse(); }
void forward_arg(unsigned int x) { write16(x); }

void live_across_call(unsigned char x) { pulse(); write8(x); }
void switch_bank(void) { other_bank(); }
void wide_arg(void) { write32(1); }
void unused_result(void) { read8(); }
void address_call(void) { ((void (*)(void))0x1234)(); }
