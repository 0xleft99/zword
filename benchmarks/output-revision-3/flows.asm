; Small Win64 calling sequences for static inspection. The two private
; producers deliberately leave a second value in a volatile register.
.code
left_value PROC
    mov edx, 17
    mov eax, 5
    ret
left_value ENDP

right_value PROC
    mov edx, 23
    mov eax, 11
    ret
right_value ENDP

sum_pair PROC
    mov eax, ecx
    add eax, edx
    ret
sum_pair ENDP

joined_return PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    test ecx, ecx
    jz other_return
    call left_value
    jmp finish_return
other_return:
    call right_value
finish_return:
    add eax, edx
    add rsp, 28h
    ret
joined_return ENDP

joined_input PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov edx, 99
    test ecx, ecx
    jz other_input
    call left_value
    jmp finish_input
other_input:
    call right_value
finish_input:
    mov ecx, 7
    call sum_pair
    add rsp, 28h
    ret
joined_input ENDP

missing_input PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call r8
    mov edx, 31
    call sum_pair
    add rsp, 28h
    ret
missing_input ENDP

; A second level of forwarding, an implicit register hand-off, and a
; missing producer on one arm. None of the emitted programs is executed.
pair_wrapper PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call sum_pair
    inc eax
    add rsp, 28h
    ret
pair_wrapper ENDP

forwarded_pair PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov edx, 99
    call left_value
    mov ecx, 13
    call pair_wrapper
    add rsp, 28h
    ret
forwarded_pair ENDP

implicit_pair PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call left_value
    mov ecx, 13
    call sum_pair
    add rsp, 28h
    ret
implicit_pair ENDP

one_sided PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    test ecx, ecx
    jz other_open
    call left_value
    jmp finish_open
other_open:
    call r8
finish_open:
    mov rax, rdx
    add rsp, 28h
    ret
one_sided ENDP

; Branches and table slots, with and without an intervening alias.
selected_callback PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    test ecx, ecx
    lea rax, left_value
    lea rdx, right_value
    cmovz rax, rdx
    call rax
    add rsp, 28h
    ret
selected_callback ENDP

open_callback PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    test ecx, ecx
    lea rax, left_value
    cmovnz rax, r8
    call rax
    add rsp, 28h
    ret
open_callback ENDP

table_callback PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov rax, [rcx]
    call qword ptr [rax+18h]
    add rsp, 28h
    ret
table_callback ENDP

indexed_callback PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rax, left_value
    lea r10, [rcx+rdx*8]
    mov [r10+8], rax
    mov [rcx+rdx*8+16], r8
    call qword ptr [rcx+rdx*8+8]
    add rsp, 28h
    ret
indexed_callback ENDP

overlap_callback PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rax, left_value
    mov [rcx+rdx*8+8], rax
    mov [rcx+rdx*8+12], r8d
    call qword ptr [rcx+rdx*8+8]
    add rsp, 28h
    ret
overlap_callback ENDP

alias_callback PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rax, left_value
    mov [rcx+rdx*8+8], rax
    mov [r8], r9
    call qword ptr [rcx+rdx*8+8]
    add rsp, 28h
    ret
alias_callback ENDP

joined_callback PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    test r8d,r8d
    jz choose_right
    lea rax, left_value
    mov [rcx+rdx*8+8],rax
    jmp invoke_join
choose_right:
    lea rax, right_value
    mov [rcx+rdx*8+8],rax
invoke_join:
    call qword ptr [rcx+rdx*8+8]
    add rsp, 28h
    ret
joined_callback ENDP

indexed_input PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea r10, [rcx+rdx*8]
    mov [r10+8], r9d
    mov [rcx+rdx*8+12], r8d
    mov ecx, [rcx+rdx*8+8]
    call sum_pair
    add rsp, 28h
    ret
indexed_input ENDP

; Distinct indices, provably disjoint fields modulo eight.
different_fields PROC
    mov [rcx+rdx*8], r9d
    mov dword ptr [rcx+r8*8+4], 37
    mov eax, [rcx+rdx*8]
    ret
different_fields ENDP

same_field PROC
    mov [rcx+rdx*8], r9d
    mov dword ptr [rcx+r8*8], 37
    mov eax, [rcx+rdx*8]
    ret
same_field ENDP

; A register loaded from one cell aliases the base of a second cell.
copied_base PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov [rcx], rdx
    mov r10, [rcx]
    lea rax, right_value
    mov [rdx+18h], rax
    call qword ptr [r10+18h]
    add rsp, 28h
    ret
copied_base ENDP

clobber_callback PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, rcx
    lea rax, left_value
    mov [rbx], rax
    call r8
    call qword ptr [rbx]
    add rsp, 20h
    pop rbx
    ret
clobber_callback ENDP

partial_join PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    test edx,edx
    jz partial_invoke
    lea rax, left_value
    mov [rcx],rax
partial_invoke:
    call qword ptr [rcx]
    add rsp, 28h
    ret
partial_join ENDP

; Two writable slots. The index choice is in the address, before the load.
selected_slot PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rax, left_value
    mov [rcx], rax
    lea rax, right_value
    mov [rcx+8], rax
    lea r10, [rcx+8]
    test edx, edx
    cmovz r10, rcx
    call qword ptr [r10]
    add rsp, 28h
    ret
selected_slot ENDP

frame_callback PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rax, left_value
    mov [rcx], rax
    mov [rsp+20h], rdx
    call qword ptr [rcx]
    add rsp, 28h
    ret
frame_callback ENDP

xmm_copy PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, rcx
    call rdx
    movaps xmm1, xmm0
    mov rcx, rbx
    call rbx
    add rsp, 20h
    pop rbx
    ret
xmm_copy ENDP

END
