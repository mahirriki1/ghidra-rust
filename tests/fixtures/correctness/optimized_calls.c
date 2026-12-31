/* Empty constraints keep the call indirect and the branch observable.
   GCC chooses the registers, branch layout and instructions. */
typedef unsigned (*Callback)(unsigned);
volatile unsigned observed;
__attribute__((noinline)) unsigned leaf(unsigned x) { return x + 2; }
Callback volatile current = leaf;
#define CALLER(name, source) \
    __attribute__((noinline)) unsigned name(unsigned x) { \
        Callback f = source; \
        __asm__ volatile ("" : "+r"(f)); \
        if (x) observed = x; \
        return f(x) + 1; \
    }
CALLER(fixed_caller, leaf)
CALLER(mutable_caller, current)
__attribute__((noinline)) int smaller(int x, int y) { return x < y ? x : y; }
