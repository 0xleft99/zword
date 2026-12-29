/* Standalone Mach-O fixture. No macOS SDK or host runtime is needed. */
.text
.p2align 4
.globl _title
_title:
#ifdef __arm64__
    adrp x8, _titleKey@PAGE
    ldr x0, [x8, _titleKey@PAGEOFF]
#else
    movq _titleKey(%rip), %rax
#endif
    ret

.p2align 4
.globl _setTitle
_setTitle:
#ifdef __arm64__
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    adrp x8, _titleKey@PAGE
    ldr x2, [x8, _titleKey@PAGEOFF]
    mov w3, #37
    bl Lselector_stub
    ldp x29, x30, [sp], #16
#else
    pushq %rbp
    movq %rsp, %rbp
    movq _titleKey(%rip), %rdx
    movl $37, %ecx
    callq Lselector_stub
    popq %rbp
#endif
    ret

.section __TEXT,__objc_stubs,regular,pure_instructions
.p2align 5
Lselector_stub:
#ifdef __arm64__
    adrp x1, Lsel@PAGE
    ldr x1, [x1, Lsel@PAGEOFF]
    adrp x16, _objc_msgSend@GOTPAGE
    ldr x16, [x16, _objc_msgSend@GOTPAGEOFF]
    br x16
    brk #1
    brk #1
    brk #1
#else
    movq Lsel(%rip), %rsi
    jmpq *_objc_msgSend@GOTPCREL(%rip)
#endif

.section __TEXT,__objc_methname,cstring_literals
Lmethod:
    .asciz "setTitle:count:"
.section __DATA,__objc_selrefs,literal_pointers,no_dead_strip
.p2align 3
Lsel:
    .quad Lmethod
.section __TEXT,__cstring,cstring_literals
Lchars:
    .asciz "window title"
.section __DATA_CONST,__cfstring,regular
.p2align 3
Lstring:
    .quad ___CFConstantStringClassReference
    .quad 0x7c8
    .quad Lchars
    .quad 12
.section __DATA_CONST,__const,regular
.p2align 3
.globl _titleKey
_titleKey:
    .quad Lstring
.subsections_via_symbols
