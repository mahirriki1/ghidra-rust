/* Freestanding static input. No external references or runtime required. */
volatile unsigned readings[8] = { 0x11223344u, 5, 11, 17, 23, 31, 41, 47 };

#if defined(__powerpc64__)
/* TOC-relative references require an entry register unavailable to a
   static local scan. Also provide a fixed MMIO-style address on this ABI. */
__attribute__((noinline, used))
unsigned load_with_toc(void) {
    return readings[1] + 3;
}
#define SAMPLES ((volatile unsigned *)0x24000ul)
#else
#define SAMPLES readings
#endif

__attribute__((noinline, used))
unsigned load_sample(void) {
    return SAMPLES[1] + 3;
}

__attribute__((noinline, used))
void store_sample(unsigned value) {
    SAMPLES[3] = value;
}

__attribute__((noinline, used))
volatile unsigned *sample_location(void) {
    return &SAMPLES[5];
}

#ifdef REFERENCE_ABI
#if defined(__arm__)
typedef float measurement;
#else
typedef double measurement;
#endif

__attribute__((noinline, used))
measurement second_measurement(measurement left, measurement right) {
    return right;
}
#endif
