/* Keep GCC's optimized register allocation independent of compiler version.
   The status == 2 path returns the value left in EAX across the call. */
.text
.macro status name, helper, value
    .globl \name
    .type \name, @function
\name:
    subq $16, %rsp
    movl $\value, %eax
    movl %edi, 12(%rsp)
    leaq 12(%rsp), %rdi
    call \helper
    movl 12(%rsp), %edx
    cmpl $2, %edx
    je 1f
    xorl %eax, %eax
    cmpl $1, %edx
    sete %al
    sall $2, %eax
1:  addq $16, %rsp
    ret
    .size \name, .-\name
.endm

.type fill, @function
fill:
    cmpl $2, (%rdi)
    jbe 1f
    movl $1, (%rdi)
1:  ret
.size fill, .-fill

.type set_eax, @function
set_eax:
    movl $7, %eax
    ret
.size set_eax, .-set_eax

.type set_al, @function
set_al:
    movb $7, %al
    ret
.size set_al, .-set_al

status as_status, fill, 9
status other_status, fill, 23
status overwritten, set_eax, 9
status partial_write, set_al, 9
.section .note.GNU-stack,"",@progbits
