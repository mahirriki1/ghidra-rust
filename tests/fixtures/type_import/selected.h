/* SPDX-License-Identifier: Apache-2.0 */
#define SLOTS(n) ((n) * 2)
#if defined(_WIN64) && __SIZEOF_LONG__ == 4
#define LANES 3
#elif defined(__LP64__)
#define LANES 5
#else
#define LANES 2
#endif
#include "slot.h"
#include <slot.h>
struct RegisterBank {
    struct Slot slots[SLOTS(LANES)];
    void *owner;
};
