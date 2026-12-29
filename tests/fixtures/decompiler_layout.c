/* Original native application fixture. No input, process, or network APIs. */
#ifdef _WIN32
#define PUBLIC __declspec(dllexport) __declspec(noinline)
#else
#define PUBLIC __attribute__((visibility("default"), noinline))
#endif

typedef struct Reading {
    unsigned char active;
    unsigned int count;
    unsigned long long total;
} Reading;

PUBLIC unsigned long long update_reading(Reading *r, unsigned int value) {
    if (r->active) {
        r->total += value;
        r->count++;
    }
    return r->total + r->count;
}

/* Sequential words can equally well be a short array. */
PUBLIC unsigned int sum_words(const unsigned int *p) {
    return p[0] + p[1] + p[2];
}

/* A dynamic offset does not establish a fixed member. */
PUBLIC unsigned int indexed_word(const unsigned int *p, unsigned int i) {
    return p[i & 3] + p[0];
}

/* Reading one byte of a word and then two array elements is legal in C.
   Ignoring the indexed access would suggest a spurious mixed-width record. */
PUBLIC unsigned int inspect_words(const unsigned int *p, unsigned int i) {
    return ((const unsigned char *)p)[0] + p[1] + p[i & 3];
}

PUBLIC unsigned int apply_bias(unsigned int value) {
    return value + 37u;
}
PUBLIC unsigned int remove_bias(unsigned int value) {
    return value - 37u;
}
typedef unsigned int (*Transform)(unsigned int);

/* A callback array has executable entries but no C++ RTTI prefix. */
#ifdef _WIN32
__declspec(dllexport)
#endif
Transform const callback_array[2] = {apply_bias, remove_bias};
#ifdef _WIN32
__declspec(dllexport)
#endif
Transform volatile configurable_callback = apply_bias;

/* Force an actual indirect load, while retaining read-only image storage. */
#ifdef _MSC_VER
#pragma section(".constcb", read)
__declspec(allocate(".constcb"))
#else
__attribute__((section(".data.rel.ro")))
#endif
Transform const volatile fixed_callback = apply_bias;

#ifdef _MSC_VER
__declspec(allocate(".constcb"))
#else
__attribute__((section(".data.rel.ro")))
#endif
Transform const * const volatile fixed_vector = callback_array;

PUBLIC unsigned int through_constant_slot(unsigned int i) {
    return fixed_callback(i) + 3u;
}

PUBLIC unsigned int through_second_slot(unsigned int i) {
    return fixed_vector[1](i) + 7u;
}

PUBLIC unsigned int through_dynamic_slot(unsigned int i, unsigned int selector) {
    return fixed_vector[selector & 1u](i) + 11u;
}

PUBLIC unsigned int runtime_callback(unsigned int i) {
    return configurable_callback(i) + 1u;
}

PUBLIC unsigned int choose_callback(unsigned int i, unsigned int second) {
    Transform action = second ? remove_bias : apply_bias;
    return action(i) + 2u;
}

/* Keep two distinct address-taken locals and a live value across recursion. */
PUBLIC unsigned int compare_samples(volatile unsigned int *a, volatile unsigned int *b) {
    return *a > *b ? *a - *b : *b - *a;
}

PUBLIC unsigned int recursive_samples(unsigned int n) {
    volatile unsigned int left = n + 37u;
    volatile unsigned int right = n * 3u;
    if (n > 0u && n < 16u) right += recursive_samples(n - 1u);
    return compare_samples(&left, &right) + left;
}

PUBLIC unsigned int constant_styles(unsigned int x) {
    return (x + 65u) ^ 0x1234u;
}
