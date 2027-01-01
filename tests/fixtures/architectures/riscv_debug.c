/* Static analysis data. Compile with DWARF, never run the output. */
#define KEEP __attribute__((noinline, used))

struct RvGauge {
    unsigned channel;
    const long *samples;
    long bias;
};

KEEP long adjust_tick(long tick, long correction) {
    return (tick ^ correction) + 7;
}

KEEP double calibrate(double volts, long count, double drift) {
    return volts * count + drift;
}

KEEP long look_up(const struct RvGauge *gauge) {
    return gauge->samples[gauge->channel] + gauge->bias;
}

KEEP long ninth(long a, long b, long c, long d, long e, long f, long g, long h, long i) {
    return a + b + c + d + e + f + g + h + i;
}
