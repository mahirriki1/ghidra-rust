/* The two calls use identical branch topology. At the first join the
 * pointer is invariant. At the second join it can point to either word.
 * Keep the exact load sites as non-function symbols in the oracle only.
 * Name the source explicitly so GNU ld does not record a random temporary
 * object name in the unstripped image's STT_FILE entry. */
.file "joins.S"
.text
.macro fixture name, conflict
.globl \name
.type \name, %function
\name:
#ifdef __aarch64__
    adrp x1, flow_slots
    add x1, x1, :lo12:flow_slots
    cbz w0, 1f
    .if \conflict
        add x1, x1, #4
    .else
        nop
    .endif
1:
\name\()_load:
    ldr w0, [x1]
#else
#ifdef __x86_64__
    lea flow_slots(%rip), %rcx
    test %edi, %edi
#else
    mov $flow_slots, %ecx
    cmpl $0, 4(%esp)
#endif
    jz 1f
    .if \conflict
#ifdef __x86_64__
        add $4, %rcx
#else
        add $4, %ecx
#endif
    .else
        nop
    .endif
1:
\name\()_load:
#ifdef __x86_64__
    mov (%rcx), %eax
#else
    mov (%ecx), %eax
#endif
#endif
    ret
.size \name, .-\name
.endm
fixture flow_agree, 0
fixture flow_conflict, 1
.section .note.GNU-stack,"",%progbits
