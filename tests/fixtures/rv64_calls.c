// Original freestanding ELF input for static analysis. Never execute it.
// Both functions are retained even when the linker optimizes the bitcode.
__attribute__((used, noinline))
unsigned long adjust_reading(unsigned long value) {
    if (value < 7)
        return 7 - value;
    return value + 3;
}

__attribute__((used, noinline))
unsigned long reading_total(unsigned long value) {
    return adjust_reading(value) + 11;
}
