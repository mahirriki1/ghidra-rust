/* Freestanding static input. No external references or runtime required. */
volatile unsigned readings[8] = { 0x11223344u, 5, 11, 17, 23, 31, 41, 47 };

__attribute__((noinline, used))
unsigned load_sample(void) {
    return readings[1] + 3;
}

__attribute__((noinline, used))
void store_sample(unsigned value) {
    readings[3] = value;
}

__attribute__((noinline, used))
volatile unsigned *sample_location(void) {
    return &readings[5];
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
