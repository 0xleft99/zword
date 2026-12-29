/* ARMv7 Thumb PIE. No libc, relocation or signal handling is required.
   The linker places .rodata below 0x1000. The displacement is negative. */
.syntax unified
.thumb
.section .rodata,"a",%progbits
format:
    .asciz "set path:%s\n"
.balign 4
filename:
    .asciz "config.dat"
.text
.balign 4
.globl set_path
.type set_path,%function
.thumb_func
set_path:
    push {r4,lr}
    mov r4,r0
    ldr r0,.Loff0
    mov r1,r4
.Ladd0:
    add r0,pc
    bl show
    ldr.w r0,.Loff1
.Ladd1:
    add r0,pc
    mov r1,r4
    bl show
    adr r0,.Linline
    mov r1,r4
    bl show
    pop {r4,pc}
.size set_path,.-set_path
.balign 4
.Loff0: .word format-(.Ladd0+4)
.Loff1: .word filename-(.Ladd1+4)
.Linline: .asciz "inline name"
.balign 4
.globl show
.type show,%function
.thumb_func
show:
    ldrb r0,[r0]
    add r0,r1
    bx lr
.size show,.-show
