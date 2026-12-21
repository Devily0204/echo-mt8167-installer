.syntax unified
.thumb

/* @section: entry_worker */

stage_entry:
    push {r4, r5, r6, r7, lr}

    LKMOV r4, endpoint_clear
    movs r0, #0
    movs r1, #0x12
clear_endpoint:
    str r0, [r4], #4
    subs r1, #1
    bne clear_endpoint

    LKMOV r4, endpoint_clear
    movw r0, #0x1700
    movt r0, #0x4597
    str r0, [r4, #4]
    movs r0, #1
    strb r0, [r4, #0x10]
    strb r0, [r4, #0x11]
    movw r0, #0x200
    strh r0, [r4, #0x12]
    mov.w r0, #0x20000
    str r0, [r4, #0xc]
    movs r0, #1
    strb r0, [r4, #0x20]

    movw r4, #0x1000
    movt r4, #0x4597
    movw r5, #0x2000
    movt r5, #0x4597
clean_stage:
    mcr p15, 0, r4, c7, c10, 1
    adds r4, #0x20
    cmp r4, r5
    blo clean_stage
    dsb sy

    LKMOV r0, dpc_list
    movw r1, #0x1b00
    movt r1, #0x4597
    str r1, [r0]
    str r1, [r0, #4]
    str r0, [r1]
    str r0, [r1, #4]
    movs r2, #0x100
    str r2, [r1, #8]

    adr r0, stage_worker
    adds r0, #1
    movs r1, #0
    movs r2, #1
    LKMOV r3, dpc_queue_thumb
    blx r3

    pop {r4, r5, r6, r7, pc}

stage_worker:
    push {r4, r5, r6, r7, lr}

    movw r0, #0xf600
    movt r0, #0x44ff
    movw r1, #0x0000
    movt r1, #0x4500
    movw r2, #0x7000
    movt r2, #0x005e
    bl lk_memcpy

    movw r4, #0xf614
    movt r4, #0x44ff
    movw r5, #0x6800
    movt r5, #0x455e
    str r5, [r4]
    movw r0, #0x6800
    movt r0, #0x455e
    movw r1, #0x7000
    movt r1, #0x455e
    ldr r2, [r4, #-4]
    bl lk_memcpy

    LKMOV r4, patch_return_true
    movw r5, #0x2001
    movt r5, #0x4770
    str r5, [r4]
    mcr p15, 0, r4, c7, c10, 1
    dsb sy

    movw r0, #0x5200
    movt r0, #0x41e4
    movw r1, #0x1720
    movt r1, #0x4597
    movw r2, #0x01e0
    bl lk_memcpy
    movw r4, #0x5200
    movt r4, #0x41e4
    movw r5, #0x5400
    movt r5, #0x41e4
clean_hook:
    mcr p15, 0, r4, c7, c10, 1
    adds r4, #0x20
    cmp r4, r5
    blo clean_hook
    dsb sy

    LKMOV r4, patch_kernel_call
    LKBL r5, patch_kernel_call, hook_runtime
    str r5, [r4]
    mcr p15, 0, r4, c7, c10, 1
    dsb sy

    LKMOV r0, dpc_list
    movw r1, #0xf5f4
    movt r1, #0x44ff
    str r1, [r0]
    str r1, [r0, #4]
    str r0, [r1]
    str r0, [r1, #4]
    movw r2, #0x0a0c
    movt r2, #0x00a0
    str r2, [r1, #8]
    LKMOV r4, boot_mode_flag
    movs r0, #4
    str r0, [r4]

    LKMOV r3, cleanup_1_thumb
    blx r3
    LKMOV r0, aux_global
    LKMOV r3, cleanup_2_thumb
    blx r3
    LKMOV r3, cleanup_3_thumb
    blx r3
    movs r0, #3
    LKMOV r3, cleanup_4_thumb
    blx r3

    LKMOV r4, patch_delay_loop
    movw r5, #0x22ff
    movt r5, #0x0212
    str r5, [r4]
    movw r5, #0x3a01
    movt r5, #0xd1fd
    str r5, [r4, #4]
    mcr p15, 0, r4, c7, c10, 1
    dsb sy

    movw r0, #0x5060
    movt r0, #0x41e4
    movw r1, #0x16c0
    movt r1, #0x4597
    movs r2, #0x10
    bl lk_memcpy
    movw r4, #0x5060
    movt r4, #0x41e4
    mcr p15, 0, r4, c7, c10, 1
    LKMOV r4, patch_loader_entry
    LKBL r5, patch_loader_entry, prolog_stub_runtime
    str r5, [r4]
    mcr p15, 0, r4, c7, c10, 1

    movw r0, #0x5080
    movt r0, #0x41e4
    movw r1, #0x16e0
    movt r1, #0x4597
    movs r2, #0x10
    bl lk_memcpy
    movw r4, #0x5080
    movt r4, #0x41e4
    mcr p15, 0, r4, c7, c10, 1
    LKMOV r4, patch_initializer_call
    LKBL_LO r5, patch_initializer_call, init_stub_runtime
    strh r5, [r4]
    LKBL_HI r5, patch_initializer_call, init_stub_runtime
    strh r5, [r4, #2]
    mcr p15, 0, r4, c7, c10, 1

    movw r0, #0x50a0
    movt r0, #0x41e4
    movw r1, #0x15c0
    movt r1, #0x4597
    movw r2, #0x0068
    bl lk_memcpy
    movw r4, #0x50a0
    movt r4, #0x41e4
    movw r5, #0x5120
    movt r5, #0x41e4
clean_dtb:
    mcr p15, 0, r4, c7, c10, 1
    adds r4, #0x20
    cmp r4, r5
    blo clean_dtb
    dsb sy
    
    LKMOV r4, patch_dtb_call
    LKBL_LO r5, patch_dtb_call, dtb_hook_runtime
    strh r5, [r4]
    LKBL_HI r5, patch_dtb_call, dtb_hook_runtime
    strh r5, [r4, #2]
    mcr p15, 0, r4, c7, c10, 1
    
    LKMOV r4, patch_secondary_call
    LKBL r5, patch_secondary_call, secondary_hook_runtime
    str r5, [r4]
    mcr p15, 0, r4, c7, c10, 1
    
    LKMOV r4, patch_boot_linux_call
    LKBL_LO r5, patch_boot_linux_call, boot_linux_hook_runtime
    strh r5, [r4]
    LKBL_HI r5, patch_boot_linux_call, boot_linux_hook_runtime
    strh r5, [r4, #2]
    mcr p15, 0, r4, c7, c10, 1

    LKMOV r4, patch_slot_guard
    movw r5, #0xe00c
    strh r5, [r4]
    mcr p15, 0, r4, c7, c10, 1
    dsb sy

    movs r0, #0
    mcr p15, 0, r0, c7, c5, 0
    dsb sy
    isb sy

    mov ip, lr
    LKMOV r3, loader_entry_thumb
    bx r3

lk_memcpy:
    LKMOV r3, memcpy_even
    bx r3

/* @section: prolog_hook */

loader_prolog_hook:
    push.w {r4, r5, r6, r7, r8, sb, lr}
    sub.w sp, sp, #0x19c
    str.w ip, [sp, #0x1b4]
    LKMOV r6, data_base
    LKMOV r4, str_boot_a
    LKMOV r7, boot_mode_flag
    LKMOV sb, str_slot_a
    movs r5, #0
    movs r8, #0
    movs sl, #0
    movs fp, #0
    movs r0, #4
    movs r1, #0
    movs r2, #0
    movw r3, #0x1f8
    movs ip, #0
    LKMOV lr, loader_resume_thumb
    bx lr

/* @section: init_wrapper */

boot_init_wrapper:
    push {r0, r1, r2, r3, lr}
    pop {r0, r1, r2, r3}
    LKMOV r0, patch_init_branch
    movw r1, #0xe004
    strh r1, [r0]
    mcr p15, 0, r0, c7, c10, 1
    dsb sy
    movs r2, #0
    mcr p15, 0, r2, c7, c5, 0
    dsb sy
    isb sy
    LKMOV r3, initializer_thumb
    blx r3
    add sp, #4
    LKMOV r3, after_initializer_thumb
    bx r3

/* @section: dtb_copy */

embedded_dtb_copy:
    movw r0, #0x0000
    movt r0, #0x4e00
    movw r1, #0x701a
    movt r1, #0x4555
    movw r2, #0xca11
dtb_copy_loop:
    ldrb r3, [r1], #1
    strb r3, [r0], #1
    subs r2, #1
    bne dtb_copy_loop
    movw r0, #0x0064
    movt r0, #0x4e00
    bx lr

/* @section: boot_linux_hook */

boot_linux_hook:
    push {r0, r1, r2, r3, r4, lr}
    movs r0, #0x41
    movw r3, #0x5000
    movt r3, #0x1100
    str r0, [r3]
    LKMOV r3, core_boot_thumb
    blx r3
    pop {r0, r1, r2, r3, r4, lr}
    bx lr

/* @section: secondary_hook */

secondary_hook:
    push {r0, r1, r2, r3, r4, lr}
    movs r0, #0x42
    movw r3, #0x5000
    movt r3, #0x1100
    str r0, [r3]
    LKMOV r3, secondary_boot_thumb
    blx r3
    pop {r0, r1, r2, r3, r4, lr}
    bx lr

/* @section: kernel_jump */
kernel_jump:
    push {r0, r1, r2, r3, r4, r5, lr}
    movs r0, #0x44
    movw ip, #0x16a1
    movt ip, #0x4597
    blx ip
    movw r3, #0x0000
    movt r3, #0x4e00
    ldr r0, [r3]
    movw ip, #0x16a1
    movt ip, #0x4597
    blx ip
    ldr r0, [r3, #4]
    movw ip, #0x16a1
    movt ip, #0x4597
    blx ip
    movw r3, #0x9eb0
    movt r3, #0x4e00
    ldr r0, [r3]
    movw ip, #0x16a1
    movt ip, #0x4597
    blx ip
    pop {r0, r1, r2, r3, r4, r5, lr}
    movs r0, #0
    movs r1, #0
    movw r2, #0x0000
    movt r2, #0x4598
    movw r5, #0x8000
    movt r5, #0x4000
    bx r5

/* @section: uart_putc */
uart_putc:
    push {r0, r1}
    movw r1, #0x5000
    movt r1, #0x1100
    str r0, [r1]
    movs r0, #0xa
    str r0, [r1]
    pop {r0, r1}
    bx lr

/* @section: kernel_hook */

kernel_entry_hook:
    push {r0, r1, r2, r3, r4, lr}
    movs r0, #0x4d
    movw ip, #0x16a1
    movt ip, #0x4597
    blx ip
    mov r4, r2
    ldr r6, [r4, #4]
    rev r6, r6
    movw r5, #0x0000
    movt r5, #0x0200
    cmp r6, r5
    bhs hook_fail
    movw r0, #0x0000
    movt r0, #0x4f00
    mov r1, r4
    mov r2, r6
    LKMOV r3, memcpy_even
    blx r3
    movw r0, #0x0000
    movt r0, #0x4f00
    movw r5, #0x0000
    movt r5, #0x0200
    rev r5, r5
    str r5, [r0, #4]
    LKMOV r1, str_memory
    LKMOV ip, fdt_path_offset_thumb
    blx ip
    cmp r0, #0
    blt hook_fail
    mov r7, r0
    sub sp, #0x10
    movs r5, #0
    str r5, [sp]
    movw r5, #0x0000
    movt r5, #0x4000
    rev r5, r5
    str r5, [sp, #4]
    movs r5, #0
    str r5, [sp, #8]
    movw r5, #0x0000
    movt r5, #0x0f7c
    rev r5, r5
    str r5, [sp, #0xc]
    mov r3, sp
    movs r0, #0x10
    str r0, [sp, #-4]!
    movw r0, #0x0000
    movt r0, #0x4f00
    mov r1, r7
    LKMOV r2, str_reg
    LKMOV ip, fdt_setprop_thumb
    blx ip
    add sp, #0x14
    cmp r0, #0
    bne hook_fail
    movw r0, #0x0000
    movt r0, #0x4f00
    LKMOV r1, str_chosen
    LKMOV ip, fdt_path_offset_thumb
    blx ip
    cmp r0, #0
    blt hook_fail
    mov r7, r0
    movw r0, #0x0000
    movt r0, #0x4f00
    mov r1, r7
    LKMOV r2, str_bootargs
    LKMOV r3, kernel_workspace
    movw r5, #0x009a
    str r5, [sp, #-4]!
    LKMOV ip, fdt_setprop_thumb
    blx ip
    add sp, #4
    cmp r0, #0
    bne hook_fail
    movs r0, #0x50
    movw ip, #0x16a1
    movt ip, #0x4597
    blx ip
    movs r5, #1
    b hook_continue
hook_fail:
    movs r0, #0x46
    movw ip, #0x16a1
    movt ip, #0x4597
    blx ip
    movs r5, #0
hook_continue:
    pop {r0, r1, r2, r3, r4, lr}
    cbz r5, hook_skip
    movw r2, #0x0000
    movt r2, #0x4f00
hook_skip:
    movw r3, #0x1641
    movt r3, #0x4597
    bx r3

/* @section: endpoint_return */

endpoint_return:
    bx lr
