/* Original x86-64 ELF and PE listing fixture. The two unnamed return sequences
 * are outside both symbol bodies, with deliberately unused bytes between
 * them. They give the editor stable, exact ranges without a compiler prologue.
 */
.text
.p2align 4
.globl main
#ifndef _WIN32
.type main, @function
#endif
main:
    call ordinary
    ret
#ifndef _WIN32
.size main, . - main
#endif

.org 16, 0x90
.globl ordinary
#ifndef _WIN32
.type ordinary, @function
#endif
ordinary:
#ifdef _WIN32
    lea 1(%rcx), %eax
#else
    lea 1(%rdi), %eax
#endif
    ret
#ifndef _WIN32
.size ordinary, . - ordinary
#endif

.org 64, 0x90
    mov $42, %eax
    ret
    .byte 0x00, 0x01, 0x02, 0x03
.org 80, 0x90
    mov $17, %eax
    ret
    .byte 0x22, 0x33, 0x44, 0x55
.data
    .long 1234
    /* Offsets 4, 12, 24, 64 and 76 are stable for both object formats. */
    .byte 0x63, 0x61, 0x66, 0xc3, 0xa9, 0, 0xff, 0xff
    .byte 0, 0x41, 0xd8, 0x3d, 0xde, 0, 0, 0, 0xdc, 0, 0, 0
    .quad main, ordinary, main, 0, 0x7fffffff
    .short 1, 2, 3, 4, 5, 6
    .byte 0, 0, 0, 0x41, 0, 0, 0, 0
#ifndef _WIN32
.section .note.GNU-stack,"",@progbits
#endif
