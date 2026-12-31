/* Original freestanding C fixture. Compile for the target, never execute. */
typedef unsigned long long U64;
typedef struct { int units; int bias; } Meter;
typedef struct { double gain; U64 stamp; } Packet;
typedef struct { U64 left, middle, right; } Triplet;
typedef struct { float xyz[3]; } Sample;
typedef union { double value; U64 bits; } Number;
#if defined(_WIN32)
# define KEEP __declspec(dllexport) __attribute__((noinline, used))
int _fltused;
#else
# define KEEP __attribute__((noinline, used))
#endif
#if defined(_WIN32) || defined(PROTOTYPE_RUNTIME)
/* Link without the CRT, including compiler-emitted aggregate copies. */
void *memcpy(void *destination, const void *source, __SIZE_TYPE__ size) {
    unsigned char *dst = destination;
    const unsigned char *src = source;
    while (size--) *dst++ = *src++;
    return destination;
}
#endif

#if defined(__x86_64__) && !defined(_WIN32)
# define MS __attribute__((ms_abi))
#else
# define MS
#endif

KEEP Meter *next_meter(Meter *base, int index) {
    return base + index;
}
KEEP int read_next(Meter *base, int index) {
    Meter *chosen = next_meter(base, index);
    return chosen->bias - chosen->units;
}
KEEP int scale_count(int count, int multiplier) {
    return count * multiplier + 2;
}
KEEP int count_twice(int n) { return scale_count(n, 2) - 1; }
KEEP double weighted(float scale, int units, double extra) {
    return scale * units + extra;
}
KEEP double use_weighted(int units) {
    return weighted(3.0f, units, 2.0) - 1.0;
}
KEEP MS double win_weighted(int a, double b, int c, float d, int e) {
    return a * b + c * d + e;
}
KEEP double use_win(int n) {
    return win_weighted(n, 2.0, 3, 4.0f, 5) + 0.25;
}
KEEP Packet rotate_packet(Packet packet, U64 stamp) {
    packet.gain += 2.0;
    packet.stamp ^= stamp;
    return packet;
}
KEEP double consume_packet(Packet *input, U64 salt) {
    Packet result = rotate_packet(*input, salt);
    return result.gain + (int)result.stamp;
}
KEEP Triplet adjust_triplet(Triplet input, U64 delta) {
    input.middle += delta;
    return input;
}
KEEP U64 read_triplet(Triplet *p, U64 delta) {
    Triplet result = adjust_triplet(*p, delta);
    return result.middle + result.right;
}
KEEP Sample shift_sample(Sample point, float x) {
    point.xyz[0] += x;
    point.xyz[1] -= x;
    return point;
}
KEEP float sample_x(Sample *p, float delta) {
    return shift_sample(*p, delta).xyz[0] + 1.0f;
}
KEEP Number flip(Number n) {
    n.bits ^= 3;
    return n;
}
KEEP Meter add_bias(Meter m, int bias) {
    m.bias += bias;
    return m;
}
KEEP U64 join_words(unsigned low, unsigned high) {
    return ((U64)high << 32) | low;
}
KEEP double bank_limit(U64 a, U64 b, U64 c, U64 d, U64 e, U64 f, Packet x, double y) {
    return (int)(a+b+c+d+e+f+x.stamp) + x.gain + y;
}
KEEP int small_stack(int a,int b,int c,int d,int e,int f,int g,int h,
                     unsigned char x, unsigned char y) {
    return a+b+c+d+e+f+g+h+x-y;
}

#if defined(__riscv)
typedef struct { unsigned long low, high; } Pair;
KEEP Pair split_last(int a, int b, int c, int d, int e, int f, int g,
                     Pair pair, unsigned long tail) {
    pair.low += a + b + c + d + e + f + g;
    pair.high -= tail;
    return pair;
}
KEEP double named_prefix(float value, int bias, ...) {
    return value + bias;
}
#endif

#if defined(__i386__) || defined(_M_IX86)
typedef struct { float value; } Gain;
KEEP Gain add_gain(Gain g, float amount) {
    g.value += amount;
    return g;
}
KEEP __attribute__((stdcall)) double std_weighted(float a, int i, double b) {
    return a - i * b;
}
KEEP __attribute__((fastcall)) int fast_sum(int a, int b, int c) {
    return a - b * c;
}
KEEP __attribute__((fastcall)) float fast_float(float x, int i, int j) {
    return x * i - j;
}
KEEP int use_fast(int n) { return fast_sum(n, 19, 31) - 1; }
KEEP double use_std(int n) { return std_weighted(3.0f, n, 2.0) - 1.0; }
KEEP __attribute__((thiscall)) int object_scale(Meter *object, int x) {
    return object->units * x - object->bias;
}
# if !defined(_WIN32)
KEEP __attribute__((regparm(1))) int reg_one(int a, int b) { return a - b * 5; }
KEEP __attribute__((regparm(2))) int reg_two(int a, int b, int c) { return a - b * c; }
KEEP __attribute__((regparm(3))) int reg_three(int a, int b, int c, int d) { return a - b * c + d; }
KEEP __attribute__((regparm(3))) int reg_mixed(float x, int a, double y, int b, int c) {
    return (x + y) * a - b * c;
}
KEEP int use_regs(int n) { return reg_three(n, 7, 19, 31) - 1; }
# endif
#endif
KEEP int fixture_entry(Meter *m, int n) { return read_next(m, n) - 3; }
