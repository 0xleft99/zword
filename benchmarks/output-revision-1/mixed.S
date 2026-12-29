// A self-contained, unwrapped ARMv7-A image for static analysis.
// No vector table. Reset switches instruction sets via BLX.
.syntax unified
.arch armv7-a
.section .text
.arm
.global reset
.type reset, %function
reset:
    b start
    .word 0, 0, 0
start:
    cpsid if
    push {r4, lr}
    mov r0, #0
    mcr p15, 0, r0, c7, c10, 2
    blx adjust
    cpsie i
    pop {r4, pc}
    // Decodes as a short Thumb function if scanned in the wrong mode.
    .hword 0xb510, 0xbd10
    .org 0x40
.thumb
.thumb_func
adjust:
    push {r4, lr}
    bl bump
    adds r0, #3
    pop {r4, pc}
    .org 0x50
.thumb_func
bump:
    adds r0, #1
    bx lr
    .org 0x60
.thumb_func
orphan:
    push {r4, lr}
    movs r0, #9
    pop {r4, pc}
    .org 0x70
.thumb_func
on_open:
    push {r4, lr}
    movs r0, #11
    pop {r4, pc}
    .org 0x78
.thumb_func
on_close:
    push {r4, lr}
    movs r0, #12
    pop {r4, pc}
    .org 0x80
    .word on_open, on_close
    .hword 0xb510, 0xbd10
    .word 0
