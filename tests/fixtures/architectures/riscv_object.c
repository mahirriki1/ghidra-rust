/* Freestanding original input for object/linked comparisons. */
#define KEEP __attribute__((noinline, used, section(".text")))
#define DATA __attribute__((section(".data"), used))

DATA volatile unsigned channels[520] = { 13, 17, 19, 23 };

KEEP unsigned adjust_channel(unsigned sample) {
    return sample ^ 5;
}

KEEP unsigned read_channel(unsigned bias) {
    return adjust_channel(channels[1]) + bias;
}

KEEP void store_channel(unsigned value) {
    channels[3] = value;
}

KEEP volatile unsigned *distant_channel(void) {
    return &channels[513];
}

DATA unsigned (*adjustment)(unsigned) = adjust_channel;
DATA volatile unsigned *distant = &channels[513];
