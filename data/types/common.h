/* SPDX-License-Identifier: Apache-2.0
 * Original layout models for the Ghidra Rust type manager.
 * The integer and pointer bases come from the target, never the host.
 */
typedef uintptr_t size_t;
typedef intptr_t ptrdiff_t;
typedef int64_t intmax_t;
typedef uint64_t uintmax_t;
typedef int8_t int_least8_t;
typedef int16_t int_least16_t;
typedef int32_t int_least32_t;
typedef int64_t int_least64_t;
typedef uint8_t uint_least8_t;
typedef uint16_t uint_least16_t;
typedef uint32_t uint_least32_t;
typedef uint64_t uint_least64_t;
typedef uint16_t char16_t;
typedef uint32_t char32_t;
typedef struct { int quot, rem; } div_t;
typedef struct { long quot, rem; } ldiv_t;
typedef struct { long long quot, rem; } lldiv_t;

/* Only FILE pointers are portable. These callback names are descriptive. */
typedef struct FILE FILE;
typedef int (*CCompare)(const void *left, const void *right);
typedef void (*CExitHandler)(void);
typedef void (*CSignalHandler)(int signal_number);
