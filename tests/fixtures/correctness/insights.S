/* Original, non-executed x86-64 examples for function evidence. */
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
begin words
mov (%rdi),%eax
mov 4(%rdi),%ecx
mov 8(%rdi),%edx
finish words
begin header
movzbl (%rdi),%eax
mov 4(%rdi),%ecx
mov 8(%rdi),%rdx
mov 12(%rdx),%eax
finish header
begin overlap
mov (%rdi),%eax
mov 4(%rdi),%ecx
mov 8(%rdi),%edx
movzwl 9(%rdi),%esi
finish overlap
begin indexed_conflict
movzbl (%rdi),%eax
mov 4(%rdi),%ecx
mov (%rdi,%rsi,4),%edx
finish indexed_conflict
begin changed_base
mov (%rdi),%eax
mov 4(%rdi),%edi
mov 8(%rdi),%edx
finish changed_base
begin signed_select
cmp %esi,%edi
cmovl %ecx,%eax
finish signed_select
begin unsigned_test
cmp %esi,%edi
setb %al
finish unsigned_test
begin changed_flags
cmp %esi,%edi
add $1,%edx
cmovl %ecx,%eax
finish changed_flags
begin conditional_load
cmp %esi,%edi
cmovg (%rdx),%eax
finish conditional_load
begin copy_bytes
mov %rdi,%rax
mov %rdx,%rcx
rep movsb
finish copy_bytes
begin fill_bytes
mov %rdi,%r8
mov %rdx,%rcx
mov %esi,%eax
rep stosb
mov %r8,%rax
finish fill_bytes
begin win_copy
push %rdi
push %rsi
mov %rcx,%rax
mov %rcx,%rdi
mov %rdx,%rsi
mov %r8,%rcx
rep movsb
pop %rsi
pop %rdi
finish win_copy
begin copy_words
mov %rdi,%rax
mov %rdx,%rcx
rep movsw
finish copy_words
begin return_source
mov %rsi,%rax
mov %rdx,%rcx
rep movsb
finish return_source
begin custom_difference
mov %r10,%rax
sub %r11,%rax
finish custom_difference
begin prefix_value
mov %rdi,%rax
finish prefix_value
begin custom_caller
mov $51,%r10d
mov $13,%r11d
call custom_difference
add $1,%rax
finish custom_caller
/* One cleanup landing pad, no catch filter. The personality address is
   opaque to the analyzer and is never invoked. */
begin protected_call
.cfi_startproc
.cfi_personality 0x03, prefix_value
.cfi_lsda 0x03, .Ltable
call prefix_value
ret
.Lcleanup:
xor %eax,%eax
ret
.cfi_endproc
.size protected_call,.-protected_call
.section .gcc_except_table,"a",@progbits
.Ltable:
.byte 0xff,0xff,0x02,7
.short 0,5,.Lcleanup-protected_call
.byte 0
.section .note.GNU-stack,"",@progbits
