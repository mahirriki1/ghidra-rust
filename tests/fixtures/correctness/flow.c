/* Freestanding ELF, inspected only. Keep the call and data oracles stable
 * across GCC/Clang and optimization levels without needing a target libc. */
volatile unsigned flow_slots[2] = { 7, 11 };

extern unsigned flow_agree(unsigned);
extern unsigned flow_conflict(unsigned);

__attribute__((noinline)) unsigned flow_update(unsigned value) {
    unsigned previous = flow_slots[0];
    flow_slots[1] = value;
    return previous;
}

unsigned flow_entry(unsigned selector) {
    unsigned left = flow_agree(selector);
    unsigned right = flow_conflict(selector);
    return flow_update(left + right) ^ selector;
}
