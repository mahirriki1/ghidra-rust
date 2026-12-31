/* Original x86-64 caller for both PE and ELF. Direct calls seed both
   legitimate entries even when all symbols have been stripped. */
    .text
    .globl probe
#ifndef _WIN32
    .type probe,@function
#endif
probe:
    sub $40, %rsp
    call increment
    call decrement

    /* Same register value on both arms. */
    lea increment(%rip), %rax
    test %ecx, %ecx
    jz 1f
    lea increment(%rip), %rax
1:  call *%rax

    /* Two different, known executable entries. */
    lea increment(%rip), %rax
    test %ecx, %ecx
    jz 2f
    lea decrement(%rip), %rax
2:  call *%rax

    /* Load before the branch, preserving the exact immutable slot. */
    mov fixed(%rip), %rax
    test %ecx, %ecx
    jz 3f
    mov %ecx, %edx
3:  call *%rax

    /* Same bytes, but the loader maps this slot writable. */
    mov mutable(%rip), %rax
    jmp 4f
4:  call *%rax

    /* Different immutable slots with identical contents. */
    mov fixed(%rip), %rax
    test %ecx, %ecx
    jz 5f
    mov duplicate(%rip), %rax
5:  call *%rax

    /* Load at the call. Discovery should retain the slot read. */
    lea fixed(%rip), %rax
    jmp 6f
6:  call *(%rax)
    add $40, %rsp
    ret

#ifdef _WIN32
    .section .rdata,"dr"
#else
    .size probe, .-probe
    .section .rodata
#endif
    .balign 8
fixed: .quad increment
duplicate: .quad increment
    .data
    .balign 8
mutable: .quad increment
#ifndef _WIN32
    .section .note.GNU-stack,"",@progbits
#endif
