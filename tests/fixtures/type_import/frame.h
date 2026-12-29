/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include "shared.h"

#pragma pack(push, 1)
struct Frame {
    Ticket id;
    unsigned char left:3, right:5;
    unsigned char kind;
    union {
        uint32_t hash;
        struct { uint16_t lo, hi; };
    };
    unsigned char bytes[ATTR_BYTES];
    Frame *next;
    Visitor visit;
    unsigned char payload[];
};
#pragma pack(pop)

typedef struct {
    Frame *head;
    uint16_t (*matrix)[3];
    Visitor table[2];
} Queue;

extern int inspect(const Queue *queue, Visitor visit, ...);
