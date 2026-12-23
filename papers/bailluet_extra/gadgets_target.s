.intel_syntax noprefix
.section .text
.global _start

gadget1:
    pop rdi
    ret
gadget2:
    pop rsi
    ret
gadget3:
    pop rdx
    ret
gadget4:
    pop rax
    ret
gadget5:
    mov rax, rdi
    xor rdi, rsi
    xor rdi, rdx
    ret
gadget6:
    pop rbx
    pop rbp
    ret

target_func:
    // unsigned long target_func(rdi=a, rsi=b, rdx=c)
    xor rax, rdi
    xor rax, rsi
    xor rax, rdx
    ret

_start:
    mov rdi, 0x41
    mov rax, 60
    syscall
