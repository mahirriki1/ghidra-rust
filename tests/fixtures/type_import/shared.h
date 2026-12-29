/* SPDX-License-Identifier: Apache-2.0 */
#ifndef GHIDRA_RUST_IMPORT_SHARED_H
#define GHIDRA_RUST_IMPORT_SHARED_H 1
#include <stdint.h>

typedef struct Frame Frame;
typedef uint32_t Ticket;
typedef int (*Visitor)(Frame *current, const unsigned char data[4]);

enum Attributes {
    ATTR_MISSING = -1,
    ATTR_NONE = 0,
    ATTR_ACTIVE = 1U << 2,
    ATTR_MASK = ATTR_ACTIVE | 3,
    ATTR_BYTES = 2 * 2 + 2
};
#endif /* GHIDRA_RUST_IMPORT_SHARED_H */
