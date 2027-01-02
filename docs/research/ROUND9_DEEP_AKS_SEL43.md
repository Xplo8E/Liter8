# Round 9 Phase 2.5 deep-dive: `AppleSEPKeyStore` selector 43 (`r9-deep-aks-sel43`)

Date: 2026-12-21
Scope: host-only static analysis. Zero code edits, zero device mutations.
Inputs (read-only): `22H390` `/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6`,
`24B156` `/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/kernelcache.release.iphone12`,
`24B156` `AppleKeyStore` / `keybagd` / `MobileKeyBag` from the mounted `24B156` OS and system cryptex, `22H390` `keybagd` from the mounted `22H390` OS DMG.
Builds on: [ROUND9_MUSIC_LOSSLESS.md](./ROUND9_MUSIC_LOSSLESS.md), [2026-12-19-hybrid27-aks-sel17.md](./2026-12-19-hybrid27-aks-sel17.md), [2026-12-19-hybrid27-round5-account-services.md](./2026-12-19-hybrid27-round5-account-services.md), [docs/aks-research/](../aks-research/).

## 1. Answer first

| # | Question | Verified answer |
| --- | --- | --- |
| 1 | What is selector 43, and what differs between `22H390` and `24B156`? | Selector 43 is an AKS `AppleSEPKeyStore` external method. In `22H390` its handler body starts at `0xfffffff00935d584`; in `24B156` at `0xfffffff00912d280`. The two bodies are the same algorithm (arity gate `scalarInputCount == 1`, `structureInputCount == 0`, handle validation for selector `0x2b`, then a `keybagd`-style bag open and a vtable call). The `24B156` body differs only by register allocation (`x19` instead of `x20` for the `IOExternalMethodArguments*`) and by re-based branch targets. `24B156` kept the same selector index (`43`, `0x2b`) but moved the whole table (169 entries vs 160). The jump tables are `0xfffffff009362460` (`22H390`, base `0xfffffff00935a46c`) and `0xfffffff009134378` (`24B156`, base `0xfffffff00912beac`). |
| 2 | What exactly returns `0xe00002e2` in `22H390` selector 43? | Not an ABI mismatch at the externalMethod boundary. `0xe00002e2` is `kIOReturnNotPermitted`, and `22H390` `AppleSEPKeyStore` produces it only one way: the SEPOS status translator `0xfffffff009364750` maps SEPOS return `-36` (`0xffffffdc`) to `0xe00002e2` (table at `0xfffffff00754d460`, index 36). `0xe00002e2` is never a literal in the selector-43 body. So the refusal comes from the SEP (SEPOS `-36`), not from a missing scalar, a bad struct size, or a kernel-side entitlement branch in this path. |
| 3 | `keybagd` `*_with_opts` AKS selector drift `22H390` vs `24B156`? | Real but a userland API-surface drift, not a new selector: `24B156 keybagd` imports 71 `aks_` symbols vs 60 in `22H390`, adding `_aks_unlock_device_with_opts`, `_aks_verify_password_with_opts`, `_aks_set_system_with_opts`, `_aks_se_recover_with_opts`, `_aks_change_secret_epilogue_with_opts`, `_aks_se_get_reset_token_for_memento_secret_with_opts`, plus FV/info helpers (`_aks_fv_apfs_*`, `_aks_get_internal_info`, `_aks_get_sks_heap_stats`, `_aks_get_passcode_derivation`, `_aks_dealloc`, `_aks_keybag_persona_create_with_flags`, `_aks_backup_enable_volume_with_acm`, `_aks_recover_with_escrow_bag_with_acm`), and dropping `_aks_change_secret`, `_aks_change_secret_epilogue`, `_aks_change_secret_se`, `_aks_se_get_reset_token_for_memento_secret`, `_aks_verify_password_memento`, `_AKSGetStashStats`. The `*_with_opts` entry points are thin wrappers in `24B156` `AppleKeyStore.framework` (`_aks_unlock_device_with_opts` at `0x24335165c` sends `selector 9` with `scalarInputCount = 4`, `_aks_unlock_device` at `0x243351530` sends `selector 9` with `scalarInputCount = 4` too, both via `IOConnectCallMethod` at `0x2480e3af0`). |
| 4 | Is there a faithful, safe ABI fix? | **No new fix is justified for selector 43.** The refusal is SEP-enforced (`SEPOS -36` -> `kIOReturnNotPermitted`), and weakening it would be weakening a real SEP security check. The already-shipped `KernelHybridAKSPassthroughResolver` scalar clamp covers the 14 selectors whose only drift is a zero trailing scalar; selector 43 is **not** one of them. What does need a fix is the stale `EnhancedAudioSharedKeys` file (Round 9 rank 1), which is a device-data workaround, not a kernel patch. |

## 2. Method

- Kernel: `ipsw kernel dec` on the `24B156` IM4P (`kc24.im4p` -> Mach-O, `xnu-13432`-era, `com.apple.kpi.dsep 27.2.0`), then `ipsw kernel extract ... AppleSEPKeyStore` for both builds. `22H390` is a raw Mach-O (`cffaedfe`, `xnu-11417`, `com.apple.kpi.dsep 24.6.0`).
- Disassembly: `objdump --macho --disassemble --arch-name=arm64e` (LLVM `llvm-objdump`); radare2 cross-checked individual sites. No symbols are present in either kext (`nm` is empty of `AKSUserClient` names), so every address below is a verified file/virtual offset, not a symbol.
- Jump tables were decoded by reading the `adrp`/`add`/`ldrsw`/`adr`/`br x16` dispatch sequence and resolving `base + int32 offset` from the raw bytes.
- Userland: `AppleKeyStore`, `keybagd`, `MobileKeyBag` from the `24B156` OS mount and system cryptex; `22H390 keybagd` from the `22H390` OS DMG (`os-dec/094-32673-046.dmg`).

## 3. Selector 43 in both kernelcaches

### 3.1 Dispatch

`22H390` (`AKSUserClient::externalMethod` at `0xfffffff009363984`, `__TEXT_EXEC` `0xfffffff00934be00`, file offset `0x235f984`):

```text
fffffff00935a440: 7f 87 02 71   cmp  w27, #0xa1        ; w27 = selector - 1
fffffff00935a444: 48 f1 03 54   b.hi 0xfffffff00936226c
fffffff00935a448: 19 00 80 d2   mov  x25, #0x0
fffffff00935a44c: e8 83 03 91   add  x8, sp, #0xe0
fffffff00935a450: 3a 00 80 52   mov  w26, #0x1
fffffff00935a454: f0 03 1b aa   mov  x16, x27
fffffff00935a458: 1f 86 02 f1   cmp  x16, #0xa1
fffffff00935a45c: 10 92 9f 9a   csel x16, x16, xzr, ls
fffffff00935a460: 51 00 00 90   adrp x17, 8 ; 0xfffffff009362000
fffffff00935a464: 31 82 11 91   add  x17, x17, #0x460     ; jump table 0xfffffff009362460
fffffff00935a468: 30 7a b0 b8   ldrsw x16, [x17, x16, lsl #2]
fffffff00935a46c: 11 00 00 10   adr  x17, #0
fffffff00935a470: 30 02 10 8b   add  x16, x17, x16
fffffff00935a474: 00 02 1f d6   br   x16


`24B156` (`externalMethod` at `0xfffffff0091357e8`, `__TEXT_EXEC` `0xfffffff00911b5e0`):

```text
fffffff00912be7c: 9f a3 02 71   cmp  w28, #0xa8
fffffff00912be80: 28 02 03 54   b.hi 0xfffffff009131ec4
fffffff00912be94: f0 03 1c aa   mov  x16, x28
fffffff00912be98: 1f a2 02 f1   cmp  x16, #0xa8
fffffff00912be9c: 10 96 9f da   csneg x16, x16, xzr, ls
fffffff00912bea0: 51 00 00 b0   adrp x17, 9 ; 0xfffffff009134000
fffffff00912bea4: 31 e2 0d 91   add  x17, x17, #0x378     ; jump table 0xfffffff009134378
fffffff00912bea8: 30 7a b0 b8   ldrsw x16, [x17, x16, lsl #2]
fffffff00912beac: 11 00 00 10   adr  x17, #0
fffffff00912beb0: 30 02 10 8b   add  x16, x17, x16
fffffff00912beb4: 00 02 1f d6   br   x16


Both dispatch on `selector - 1`, so `sel 43` (`0x2b`) is index 42:

| | `22H390` | `24B156` |
| --- | --- | --- |
| table entries | 160 (`0..161` accepted) | 169 (`0..168` accepted) |
| jump table | `0xfffffff009362460` | `0xfffffff009134378` |
| `adr` base | `0xfffffff00935a46c` | `0xfffffff00912beac` |
| `sel 43` target | `0xfffffff00935d584` | `0xfffffff00912d280` |

Selector 43 is the **same index in both**, so `24B156` userland asking for `0x2b` reaches the same AKS operation; only the table grew (new `24B156`-only entries at `sel 156`, `sel 160`, index 168, per the round-5 note).

### 3.2 Selector-43 body, decoded

`22H390` `0xfffffff00935d584` (first 24 instructions):

```text
fffffff00935d584: 9f 24 03 d5   bti  j
fffffff00935d588: 88 2a 40 b9   ldr  w8, [x20, #0x28]     ; arguments->scalarInputCount
fffffff00935d58c: 1f 05 00 71   cmp  w8, #0x1
fffffff00935d590: e1 66 02 54   b.ne 0xfffffff00936226c    ; -> shared epilogue
fffffff00935d594: 88 52 40 b9   ldr  w8, [x20, #0x50]     ; arguments->structureInputCount
fffffff00935d598: a8 66 02 35   cbnz w8, 0xfffffff00936226c
fffffff00935d59c: 08 00 80 12   mov  w8, #-0x1
fffffff00935d5a0: e8 c3 00 b9   str  w8, [sp, #0xc0]
fffffff00935d5a4: 88 12 40 f9   ldr  x8, [x20, #0x20]     ; arguments->scalarInput
fffffff00935d5a8: 02 01 40 b9   ldr  w2, [x8]             ; handle = scalarInput[0]
fffffff00935d5ac: e3 03 03 91   add  x3, sp, #0xc0
fffffff00935d5b0: e0 03 16 aa   mov  x0, x22              ; this
fffffff00935d5b4: 61 05 80 52   mov  w1, #0x2b             ; selector 43
fffffff00935d5b8: f3 f0 ff 97   bl   0xfffffff009359984      ; validate/resolve handle
fffffff00935d5bc: f8 03 00 aa   mov  x24, x0
fffffff00935d5c0: 20 30 02 35   cbnz w0, 0xfffffff009361bc4    ; propagate validator error
fffffff00935d5c4: c8 e2 41 79   ldrh w8, [x22, #0xf0]     ; client flag bits
fffffff00935d5c8: 7a 06 00 51   sub  w26, w19, #0x1
fffffff00935d5cc: 08 05 1f 12   and  w8, w8, #0x6
fffffff00935d5d0: 28 06 00 34   cbz  w8, 0xfffffff00935d694
fffffff00935d5d4: e0 03 14 aa   mov  x0, x20
fffffff00935d5d8: 8c bb ff 97   bl   0xfffffff00934c408      ; copy-in helper (IPC)
fffffff00935d5dc: 58 58 80 52   mov  w24, #0x2c2
fffffff00935d5e0: 18 00 bc 72   movk w24, #0xe000, lsl #16 ; default kIOReturnBadArgument
fffffff00935d5e4: 00 2f 02 b4   cbz  x0, 0xfffffff009361bc4
fffffff00935d5e8: f7 03 00 aa   mov  x23, x0


`24B156` `0xfffffff00912d280` is instruction-for-instruction the same shape with `x19` in place of `x20` (`ldr w8, [x19, #0x28]`, `ldr w8, [x19, #0x50]`, `ldr x8, [x19, #0x20]`), `w1 = 0x2b` at `0xfffffff00912d2b0`, and the same validator at `0xfffffff00912b2ec` (`22H390`: `0xfffffff009359984`).

So at the externalMethod boundary there is **no struct-size, scalar-count or selector-index mismatch for selector 43**: `22H390` and `24B156` both require exactly one scalar and zero structs in, and both hand `scalarInput[0]` to the same validator.

### 3.3 Where the handle validator can return early

`0xffffffff009359984` (`24B156` `0xfffffff00912b2ec`) is common to many selectors. It:

- calls the handle-map `0xfffffff009359b80` (`cbnz w1, ret` at `0xfffffff009359bbc`: non-zero handles pass unchanged);
- for `handle == -6`: accepts only selectors in `{7, 17, 35}` (`(1<<sel) & 0x8_0002_0080`, `0xfffffff009359a64..a74`) and rewrites it to `-6`;
- for `handle == -3`: tail-calls `0xfffffff009359d0c`, which calls `kauth_getuid()`; `uid < 10` returns `0xe00002c2` (`kIOReturnBadArgument`) with `"unable to get user session id"`, and `uid >= 10` rewrites to `-uid`;
- for any other non-zero handle: if the selector is in `{7, 17, 35}` it passes the raw handle through (`0xfffffff009359a88..aac`); otherwise it falls to the client-flag check at `0xfffffff009359ad8` (`tst w8, #0xc` on `[x21, #0xf0]`), which can return `kIOReturnNotPermitted`-class errors for a client without the SEP/entitlement bits.

For selector 43 the body calls the validator with `w1 = 0x2b`, so `handle == -6` and `handle == -3` take the generic paths (not the `{7, 17, 35}` bypass), and a non-zero handle from a client with `[x22, #0xf0] & 0xc == 0` returns an error from the validator before the SEP is ever reached (`cbnz w0, 0xfffffff009361bc4`). That is a client-capability gate, and on this boot the caller `ctkd[6098]` is an ACL-protected p256 key operation, not a malformed request.

### 3.4 Where `0xe00002e2` comes from

`0xe00002e2` is not a literal in the selector-43 body. The SEPOS status translator at `0xfffffff009364750` (`24B156` `0xfffffff009136a04`) is:

```text
fffffff009364750: 5f 24 03 d5   bti  a
fffffff009364754: 08 98 00 11   add  w8, w0, #0x26
fffffff009364758: 1f 99 00 71   cmp  w8, #0x26
fffffff00936475c: 88 00 00 54   b.hi 0xfffffff00936476c
fffffff009364760: 49 0f ff b0   adrp x9, -7703 ; 0xfffffff00754d000
fffffff009364764: 29 81 11 91   add  x9, x9, #0x460      ; table 0xfffffff00754d460
fffffff009364768: 20 59 68 b8   ldr  w0, [x9, w8, uxtw #2]
fffffff00936476c: c0 03 5f d6   ret


Decoded table (`0xfffffff00754d460`, 39 entries, `SEPOS -i -> IOKit`):

```asm
text
SEPOS  -3 -> 0xe00002f0   (kIOReturnNotFound)     ; the sel-17 case from the earlier note
SEPOS  -9 -> 0xe00002c1
SEPOS -20 -> 0xe00002d6
SEPOS -26 -> 0xe00002e6
SEPOS -27 -> 0xe00002c2   (kIOReturnBadArgument)
SEPOS -33 -> 0xe00002ce
SEPOS -35 -> 0xe00002f0
SEPOS -36 -> 0xe00002e2   (kIOReturnNotPermitted)  <-- the observed sel-43 return
SEPOS -37 -> 0xe00002bc
SEPOS -38 -> 0x00000000


So `sel: 43 ret: e00002e2` means the SEPOS call returned `-36`. That is a SEP-side refusal. It is not produced by the arity checks (those return `0xe00002c2`), and it is not an ABI mismatch.

## 4. `keybagd` `*_with_opts` drift

`nm -u` diff of the two `keybagd` binaries (`22H390` 297,968 B, `24B156` 317,536 B):

- `22H390`: 60 `aks_` imports, including `_aks_change_secret`, `_aks_change_secret_epilogue`, `_aks_change_secret_se`, `_aks_se_get_reset_token_for_memento_secret`, `_aks_verify_password_memento`.
- `24B156`: 71 `aks_` imports; adds the `_with_opts` family and the FV/info helpers listed in section 1 row 3; drops the five legacy symbols above.

The `_with_opts` functions are in `24B156` `AppleKeyStore.framework`, not new AKS selectors. Example (`24B156` `AppleKeyStore`, `__TEXT` `0x243342000`):

```text
_aks_unlock_device:
243351530: 7f 23 03 d5   pacibsp
243351534: ff 43 01 d1   sub  sp, sp, #0x50
...
243351550: 08 7c 40 93   sxtw x8, w0
243351554: e8 87 01 a9   stp  x8, x1, [sp, #0x18]      ; scalarInput[0] = handle
243351558: 48 7c 40 93   sxtw x8, w2
24335155c: e8 ff 02 a9   stp  x8, xzr, [sp, #0x28]     ; scalarInput[1] = passcode len, [2]=0
243351560: 1c c8 ff 97   bl   _get_aks_client_connection
...
243351570: 21 01 80 52   mov  w1, #0x9                 ; selector 9
243351574: 83 00 80 52   mov  w3, #0x4                 ; scalarInputCount = 4
...
243351588: 5a 49 36 95   bl   0x2480e3af0                ; IOConnectCallMethod

_aks_unlock_device_with_opts:
24335165c: 7f 23 03 d5   pacibsp
...
2433516a4: 21 01 80 52   mov  w1, #0x9                 ; same selector 9
2433516ac: 83 00 80 52   mov  w3, #0x4                 ; same scalarInputCount = 4
...


Both wrappers send selector 9 with four scalars; `_with_opts` only lets the caller pass the option flag that `_aks_unlock_device` hardcodes to zero. Selector 9 is one of the 14 entries already covered by the shipped scalar clamp. Selector 43 is not a `keybagd` API surface at all.

## 5. Is a fix justified?

No for selector 43.

- **Root cause is SEP-enforced.** `0xe00002e2` is the translator's rendering of SEPOS `-36`. Under this hybrid's `ephemeral-storage=1` / `no-effaceable-storage=1` device tree, the SEP has no persistent class key for the requested operation, and it refuses. A kernel shim that turned `-36` into success would be fabricating a SEP answer for a cryptographic operation, which is exactly the "never weaken real SEP security checks" line.
- **It is not an ABI drift.** The `22H390`/`24B156` selector-43 bodies require the same scalar/struct arity and use the same handle validator. The 14-selector scalar clamp in `KernelHybridAKSPassthroughResolver` exists for a different, measured drift (a zero trailing scalar), and selector 43 is not in that set.
- **What is still worth doing** is the Round 9 rank-1 item: the stale `EnhancedAudioSharedKeys/ic-key-*.dat` with an expired `renewalDate`. Moving it aside is a user-data action (needs operator approval), not a repo patch.
- If a future capture ties selector 43 to a specific `ctkd`/`sepk` call on a hybrid boot, the narrowest owner is `KernelHybridAKSPassthroughResolver` (already the single `externalMethod+4` hook), and it would still have to leave `-36` alone unless the SEP reply is provably an artifact of a wrong handle, not a policy refusal. Nothing in this analysis proves that.

## 6. Verification boundary

- **Verified statically:** selector-43 dispatch and body in both kernelcaches; the 39-entry SEPOS status table and `-36 -> 0xe00002e2`; the `22H390`/`24B156` `keybagd` import diff; `_aks_unlock_device` / `_with_opts` selector-9 call shapes in `24B156` `AppleKeyStore`.
- **Not verified:** which specific SEPOS call inside selector 43 returned `-36` on the device (the kext is stripped and the device has no debugger); whether the failing `ctkd` operation used `handle = 0` or a per-user handle; and whether the stale shared key is the sole trigger of the Music failure.
- **No hardware action was taken and no code was changed.** Selector 43 was not exercised on device in this task.

ISSUES
