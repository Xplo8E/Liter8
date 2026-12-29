// 24C101 n104ap iBEC. Enter by B from the successful SEPFW writer's
// 0xca4ac branch. This executes only after the five descriptor stores.
// The build script patches the two NOPs to BL printer / B writer epilogue.
// The printer consumes Apple-arm64 varargs from its caller's SP.

.text
.p2align 2
_liter8_descriptor_hook:
    sub sp, sp, #0x50
    stp x23, x24, [sp]
    stp x25, x26, [sp, #0x10]
    str x9, [sp, #0x20]
    stp x8, x9, [sp, #0x28]
    str x30, [sp, #0x38]
    adr x0, _liter8_descriptor_format
    nop                         // patched BL 0xac3d4
    ldp x8, x9, [sp, #0x28]
    ldr x30, [sp, #0x38]
    add sp, sp, #0x50
    mov w0, #0                  // keep writer's success return
    nop                         // patched B 0xca388

.p2align 2
_liter8_descriptor_format:
    .asciz "L8SEPFW %016llx %016llx %016llx %016llx %016llx\n"
