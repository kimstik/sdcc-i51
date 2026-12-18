/* Keep sample external: the ABI returns its high byte in DPH. */
extern unsigned int sample(void);

#define HIGH ((unsigned char)(n >> 8))
#ifdef SHARED
#define THIRD case 3:
#else
#define THIRD case 3: return 2;
#endif
#define VECTOR(first, last, fallback) \
  switch ((unsigned char)n) { \
    case 0: return first; \
    case 1: return 7; \
    case 2: return 90; \
    THIRD \
    case 4: return 53; \
    case 5: return 35; \
    case 6: return 11; \
    case 7: return last; \
    default: return fallback; \
  }

unsigned char vector_dead(void)
{
  unsigned int n = sample();
#ifdef TAKEN
  if ((unsigned char)n <= 1) return 99;
#endif
  VECTOR(31, 81, 0)
}

unsigned char vector_live(void)
{
  unsigned int n = sample();
#if defined(DEFAULT_READ)
  VECTOR(31, 81, HIGH)
#elif defined(LAST_READ)
  VECTOR(31, HIGH, 0)
#else
  VECTOR(HIGH, 81, 0)
#endif
}

/* Short jump tables are outside the scope of the first patch. */
#define JUMPS(first) \
  switch ((unsigned char)n) { \
    case 249: return first; \
    case 250: return 7; \
    case 251: return 90; \
    case 252: return 2; \
    case 253: return 53; \
    case 254: return 35; \
    case 255: return 11; \
    default: return 0; \
  }

unsigned char jump_dead(void)
{
  unsigned int n = sample();
  JUMPS(31)
}

unsigned char jump_live(void)
{
  unsigned int n = sample();
  JUMPS(HIGH)
}
