/* SPDX-License-Identifier: Apache-2.0
 * Independently check the fixture's offsets using a native C compiler. */
#include <stddef.h>
#include "frame.h"

_Static_assert(ATTR_MASK == 7 && ATTR_BYTES == 6, "constant expressions");
_Static_assert(_Alignof(Frame) == 1 && offsetof(Frame, hash) == 6, "packing");
_Static_assert(offsetof(Frame, hi) == 8 && offsetof(Frame, bytes) == 10, "anonymous members");
_Static_assert(offsetof(Frame, next) == 16, "bitfields and array");
_Static_assert(offsetof(Frame, payload) == 16 + 2 * sizeof(void *), "flexible tail");
_Static_assert(sizeof(Frame) == offsetof(Frame, payload), "no final padding");
_Static_assert(sizeof(Queue) == 4 * sizeof(void *), "callbacks and pointer to array");
_Static_assert(_Alignof(Queue) == _Alignof(void *), "restored packing");
