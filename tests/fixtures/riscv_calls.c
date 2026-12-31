// Original freestanding RV32/RV64 ELF input for static analysis. Never execute it.
// Both functions are retained even when the linker optimizes the bitcode.
__attribute__((used, noinline))
unsigned long adjust_reading(unsigned long value) {
    // RVC permits a compiler to emit only 32-bit instructions. Put one
    // compressed no-op before its code so mixed widths are always exercised.
    __asm__ volatile (".2byte 0x0001");
    if (value < 7)
        return 7 - value;
    return value + 3;
}

__attribute__((used, noinline))
unsigned long reading_total(unsigned long value) {
    return adjust_reading(value) + 11;
}
