/* Static analysis input only. No runtime, syscalls, or target execution. */
#if defined(MIXED_ARM)
#define LEAF_MODE __attribute__((target("thumb")))
#else
#define LEAF_MODE
#endif

LEAF_MODE __attribute__((noinline))
int adjust_reading(int value) {
    return value * 3 + 7;
}

__attribute__((noinline))
int total_readings(int value, int cutoff) {
    if (value < cutoff)
        return cutoff - value;
    return adjust_reading(value) + 11;
}

#if defined(RELOCATABLE)
extern int other_reading(int);
__attribute__((noinline))
int external_reading(int value) {
    return other_reading(value) - 4;
}
int (*reading_pointer)(int) = adjust_reading;
#endif
