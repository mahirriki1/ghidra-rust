# Original, non-executed x86-64 examples for function evidence.
.text
.macro begin name
.global \name
.type \name,@function
\name:
.endm
.macro finish name
ret
.size \name,.-\name
.endm
begin split_slots
mov %edi,-8(%rsp)
mov -8(%rsp),%eax
mov -8(%rsp),%ecx
mov %esi,-8(%rsp)
mov -8(%rsp),%edx
finish split_slots
begin uncertain_slots
mov %edi,-8(%rsp)
mov -8(%rsp),%ax
mov %esi,-8(%rsp)
lea -8(%rsp),%rdx
mov -8(%rsp),%ecx
mov %esi,-8(%rsp)
push %rax
mov -8(%rsp),%eax
pop %rdx
finish uncertain_slots
.section .note.GNU-stack,"",@progbits
