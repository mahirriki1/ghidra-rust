/* One dense jump table is reachable only through a case of the outer one.
 * The only call to inner_helper is behind both dispatches. */
volatile unsigned nested_value = 37;

__attribute__((noipa)) unsigned inner_helper(unsigned value) {
    return value + nested_value;
}

__attribute__((noipa)) unsigned nested(unsigned a, unsigned b) {
    switch (a) {
    case 0: return nested_value + b;
    case 1: return nested_value - b;
    case 2: return nested_value * b;
    case 3: return nested_value ^ b;
    case 4: return nested_value | b;
    case 5: return nested_value & b;
    case 6: return nested_value * 5 + b;
    case 7:
        switch (b) {
        case 0: return nested_value + 23;
        case 1: return nested_value * 7;
        case 2: return nested_value - 42;
        case 3: return nested_value ^ 77;
        case 4: return inner_helper(b) + 1;
        case 5: return nested_value & 51;
        case 6: return nested_value | 39;
        case 7: return nested_value >> 4;
        default: return 63;
        }
    default: return 31;
    }
}
int main(int argc, char **argv) {
    (void)argv;
    return (int)nested((unsigned)argc, nested_value);
}
