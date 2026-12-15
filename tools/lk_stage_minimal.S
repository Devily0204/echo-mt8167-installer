.syntax unified
.thumb

/* DIRECT_ENTRY_BEGIN */

cpsid if
mrs r0, cpsr
bic r0, r0, #0x1f
orr r0, r0, #0x13
msr cpsr_c, r0
movw r0, #0x0000
movt r0, #0x4597
mov sp, r0
push {r4, r5, r6, r7, lr}
/* DIRECT_ENTRY_END */
/* CANARY_ENTRY */
movs r0, #0x53
bl uart_putc

movw r4, #0x1000
movt r4, #0x4597
movw r5, #0x2000
movt r5, #0x4597
bl clean_invalidate_range

/* KERNEL_SIZE_R7 */
movw r4, #0x0a00
movt r4, #0x4500
mov r5, r4
add r5, r5, r7
bl clean_invalidate_range
movs r0, #0x43
bl uart_putc

movw r6, #0x0a00
movt r6, #0x4500
movw r5, #0x8000
movt r5, #0x4000
/* KERNEL_SIZE_R7 */
copy_kernel:
ldrb r3, [r6], #1
strb r3, [r5], #1
subs r7, #1
bne copy_kernel
/* CANARY_COPY */

movw r4, #0x8000
movt r4, #0x4000
movw r5, #0x8000
movt r5, #0x4000
/* KERNEL_SIZE_R7 */
add r5, r5, r7
bl clean_invalidate_range

movw r4, #0x0000
movt r4, #0x4598
/* INITRD_END */
bl clean_invalidate_range
/* CANARY_CACHE */

movs r0, #0x4b
bl uart_putc

movw r3, #0x42f9
movt r3, #0x41e1
blx r3
movw r0, #0x504c
movt r0, #0x41e5
movw r3, #0xbbf5
movt r3, #0x41e1
blx r3
movw r3, #0x2d1d
movt r3, #0x41e1
blx r3
movs r0, #3
movw r3, #0xbe85
movt r3, #0x41e1
blx r3
/* CANARY_CLEANUP */
/* MMU_OFF_OPTION */

cpsid if
dsb sy
movs r0, #0
mcr p15, 0, r0, c7, c5, 0
dsb sy
isb sy
/* CANARY_MMU */
/* CANARY_VERIFY */

movs r0, #0
movs r1, #0
movw r2, #0x0000
movt r2, #0x4598
movw r5, #0x8000
movt r5, #0x4000
bx r5

clean_invalidate_range:
sub r5, r5, #1
mvn r3, #0x1f
and r5, r5, r3
add r5, r5, #0x20
and r4, r4, r3
cache_line:
mcr p15, 0, r4, c7, c10, 1
adds r4, #0x20
cmp r4, r5
blo cache_line
dsb sy
bx lr

uart_putc:
movw r1, #0x5000
movt r1, #0x1100
str r0, [r1]
bx lr

/* STAGE_PADDING */
