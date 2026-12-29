/* Small freestanding workload for desktop and matched function measurements.
 * No CRT, debug companions or external libraries. Analyze as data only. */
#ifdef _MSC_VER
#define ENTRY __declspec(dllexport) __declspec(noinline)
#else
#define ENTRY __attribute__((noinline))
#endif

const volatile unsigned char search_wildcard_marker[] = {
    0xe3, 0xd9, 0x6e, 0xa5, 0x16, 0xb7, 0xc8, 0x71,
    0xd9, 0x6e, 0xa5, 0x80, 0xb7, 0xc8, 0xae
};
const volatile char message[] = "Native desktop benchmark";

ENTRY unsigned int branch_loop(unsigned int count) {
    unsigned int total = 0;
    for (unsigned int index = 0; index < count; ++index) {
        if (index & 1) {
            total += index * 3;
        } else {
            total ^= index + 7;
        }
    }
    return total;
}

ENTRY int main(void) {
    unsigned int count = search_wildcard_marker[4] + message[0];
    return (int)(branch_loop(count) & 255);
}
