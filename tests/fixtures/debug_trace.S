/* A two-iteration loop with one taken and one fall-through branch.
 * Link without startup code so that every stop from entry is deterministic. */
.text
.globl _start
.type _start, @function
_start:
    mov $2, %ecx
.Lagain:
    dec %ecx
    jnz .Lagain
    xor %edi, %edi
    mov $60, %eax
    syscall
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
