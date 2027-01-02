# iOS 27.2.1 (`24B156`, `iPhone12,5` / `d431ap`) Binary Measurements & Donor Overlay Verification

> **Scope & Provenance:** Every measurement below was taken directly against the real Apple firmware artifacts on disk for **iOS 27.2.1 (`24B156`, `iPhone12,5` / `d431ap`, dual-board IPSW with `iPhone12,3` / `d421ap`)** and **iOS 18.7.12 (`22H390`, `iPhone11,6` / `d331pap`)**. No Liter8 source code files were modified. All temporary read-only `hdiutil` mounts were detached via `trap cleanup EXIT` and verified clear via `hdiutil info`.

---

## 1. Environment, Disk Space & Measured Artifacts

| Artifact | Path | Measured Size (Bytes) | Role / Notes |
| --- | --- | ---: | --- |
| `24B156` Restore IPSW | [`iPhone12,3,iPhone12,5_27.2.1_24B156_Restore.ipsw`](/Users/tretrauit/Documents/code/firmware-research/24B156/iPhone12,3,iPhone12,5_27.2.1_24B156_Restore.ipsw) | `11,168,283,301` | Dual-board `iPhone12,3` / `iPhone12,5` (`27.2.1` / `24B156`) |
| `24B156` `BuildManifest.plist` | [`BuildManifest.plist`](/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/BuildManifest.plist) | `642,065` | `d431ap` Erase identity: `ApChipID=0x8030`, `ApBoardID=0x02` |
| `24B156` `Cryptex1,SystemOS` (AEA) | [`141-10319-234.dmg.aea`](/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/141-10319-234.dmg.aea) | `2,415,919,104` | Extracted from IPSW |
| `24B156` `Cryptex1,SystemOS` (Plaintext DMG) | [`141-10319-234.dmg`](/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/141-10319-234.dmg) | `6,178,209,792` | Decrypted via `scripts/rootfs.py` `decrypt()` (no key logged) |
| `24B156` `Cryptex1,AppOS` (Plaintext DMG) | [`141-08824-252.dmg`](/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/141-08824-252.dmg) | `16,777,216` | Unencrypted DMG extracted from IPSW |
| `24B156` `OS.dmg` (AEA) | [`141-09290-223.dmg.aea`](/Users/tretrauit/Documents/code/firmware-research/24B156/os-dec/141-09290-223.dmg.aea) | `8,187,281,408` | Extracted after confirming `60.53 GiB` free (`>= 25 GiB` threshold) |
| `24B156` `OS.dmg` (Plaintext DMG) | [`141-09290-223.dmg`](/Users/tretrauit/Documents/code/firmware-research/24B156/os-dec/141-09290-223.dmg) | `9,514,778,624` | Decrypted via `scripts/rootfs.py` `decrypt()`; `44 GiB` remaining free |
| `24B156` Kernelcache (decompressed Mach-O) | [`kc24.bin`](/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/kc24.bin) | `67,862,528` | `ipsw kernel dec` from `kernelcache.release.iphone12` (`21,957,404` B IM4P) |
| `22H390` `OS.dmg` (Plaintext DMG) | [`094-32673-046.dmg`](/Users/tretrauit/Documents/code/firmware-research/22H390/os-dec/094-32673-046.dmg) | `7,736,393,728` | Pre-existing decrypted `22H390` System rootfs |
| `22H390` Kernelcache (`iPhone11,6`) | [`kernelcache.release.iPhone11,2_4_6`](/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6) | `58,114,048` | Decompressed `Mach-O 64-bit arm64e` |
| Extracted `24B156` `libsystem_kernel.dylib` | [`libsystem_kernel.dylib`](/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/libsystem_kernel.dylib) | `428,568` | Current version `13432.42.3`, `minos 27.2`, `ARM64E USR00` |
| Extracted `24B156` `AppleKeyStore` | [`AppleKeyStore`](/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/AppleKeyStore) | `899,944` | Extracted from `24B156` DSC |
| Extracted `24B156` `IOMobileFramebuffer` | [`IOMobileFramebuffer`](/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/IOMobileFramebuffer) | `448,576` | Extracted from `24B156` DSC |

### Disk & Mount State After Completion
- `/dev/disk3s5` (`/System/Volumes/Data`): `460Gi` total, `387Gi` used, **`44Gi` available** (`90%` capacity, above the `>= 20 GiB` requirement).
- `hdiutil info` confirmed **zero** `24B156` DMGs or `22H390/os-dec/094-32673-046.dmg` remain attached (`images : 6` consisted solely of the pre-existing 3 CoreSimulator images and 3 pre-existing `22H390/work/sshrd-*` ramdisk mounts).

---

## 2. Executive Summary of Hard Findings

1. **New Hard P0 Blocker — `24B156` DSC Exceeds `22H390` `SHARED_REGION_SIZE_ARM64` (`0x180000000` / 6 GiB):**
   - `24B156` `dyld_shared_cache_arm64e` raw header (`+0xe0` / `+0xe8`) measures `sharedRegionStart = 0x180000000` and **`sharedRegionSize = 0x187948000` (`6,569,623,552` bytes = `6.1184 GiB`)**, ending at `0x307948000` — **`0x7948000` (`127,172,608` bytes = `121.28 MiB`) past the 6 GiB boundary**.
   - Note: `ipsw dyld info` prints a rounded string `Shared Region: 6GB, address: 0x180000000 -> 0x307948000`, masking the overflow unless the hex end address or raw header field `+0xe8` is inspected.
   - `22H390` XNU hardcodes `mov x24, #0x180000000; mov x25, #0x180000000` in `vm_shared_region_create` (`0xfffffff007f9b398`), capping the submap (`0xfffffff007f9b420`) at `0x180000000`. `vm_shared_region_map_file` (`0xfffffff007f9d190`) enters relative offsets into that submap via `vm_map_enter` (`0xfffffff007f58984`), so `.79.dyldlinkedit` (`0x2de1d8000..0x307944000`), `Dynamic Config` (`0x307944000..0x307948000`), and `.symbols` (`0x307948000 + 0x4000`) overflow `0x180000000` (`KERN_NO_SPACE (3)` -> `ENOMEM (12)`).
2. **`mach_msg2_internal` / `MACH64_POLICY_*` (`<< 32` vs `<< 48`) — NOT a User-Kernel ABI Break:**
   - Neither `24B156` `libsystem_kernel.dylib` (`_mach_msg2_internal` at `0x23cbc82bc`) nor `24B156` `/usr/lib/dyld` (`_mach_msg2_internal` at `0x1f5d4`) passes any `option64` bit `>= 37`. Both kernels (`22H390` `0xfffffff007e83590` and `24B156` `0xfffffff00a1eac34`) apply the **exact same entry allowlist mask** `0x0000001f_0fb6dbbf` (`| 0x10000`). The shift from `<< 48` (`22H390`) to `<< 32` / `<< 40` (`24B156`) is purely kernel-internal to XNU after masking user options.
3. **New BSD Syscalls, Mach Trap #63, and `mach_vm` MIG Drift:**
   - **9 previously `nosys` BSD syscalls** are active in `24B156` (`kc24.bin`) and directly invoked by `24B156` `libsystem_kernel.dylib`: `#148 pipe2`, `#149 sys_dup3` (`_dup3`), `#164 funmount`, `#214 fchflagsat`, `#215 getumask`, `#246 aio_readv`, `#247 aio_writev`, `#249 fsctlat`, `#352 guarded_ftruncate_np`. (`#535 objc_bp_assist_cfg_np` in `22H390` became `enosys` in `24B156`.)
   - **Mach trap `#63` (`-0x3f`)** `mach_vm_reclaim_update_kernel_accounting_trap` changed from `kern_invalid` (`nargs=0`) in `22H390` to active (`nargs=3`) in `24B156`, with a stub in `24B156` `libsystem_kernel.dylib`.
   - **MIG `mach_vm_subsystem`:** expanded `4800..4828` -> `4800..4830` (`4826` `_mach_vm_deferred_reclamation_buffer_resize`, `4828` `_mach_vm_deferred_reclamation_buffer_query`, `4829` `__kernelrpc_mach_vm_reallocate` called from `24B156` `libsystem_kernel.dylib`; `4822`/`4823` grew `argc`/`max_reply_msg`; `4815` `_Xmach_vm_region_recurse` `max_reply_msg` grew `144` -> `152` matching `0x15` vs `0x13` words, though `22H390` clamps `min(infoCnt, 0x13)`).
4. **`AppleKeyStore` `aks_unlock_bag` — Hard Kernel-User ABI Break:**
   - `24B156` `__aks_unlock_bag` (`0x2433509b0`) calls `_IOConnectCallMethod` (`0x18f5797cc`) with `selector = 0xc (12)`, **`scalarInputCount = 5`**.
   - `22H390` `AppleSEPKeyStore` selector `12` (`0xfffffff00935bf44`) strictly requires `scalarInputCount == 3` (`kIOReturnBadArgument = 0xe00002c2` otherwise), whereas `24B156` `AppleSEPKeyStore` `jt[11]` (`0xfffffff00912d9b8`, `w28 = selector - 1 = 11`) accepts `3`, `4`, or `5`.
5. **`IOMobileFramebuffer` `SwapEnd` — Hard Kernel-User ABI Break:**
   - `24B156` `_kern_SwapEnd` (`0x22d459334`) calls `_IOConnectCallStructMethod` (`0x18f579620`) with `selector = 5`, **`inputStructCnt = 0x6e0` (`1,760` bytes)**.
   - `22H390` `IOMobileGraphicsFamily` `IOExternalMethodDispatch` table `sel[5]` (`0xfffffff007d82898`) requires **`structIn = 0x514` (`1,300` bytes)**, guaranteed to fail with `kIOReturnBadArgument` (`0xe00002c2`), whereas `24B156` `IOMobileGraphicsFamily` `sel[5]` (`0xfffffff00802f528`, 40-byte entries) expects `structIn = 0x6e0` (`1,760` bytes).
6. **Real `hybrid_rootfs.py` Dry-Runs Passed:**
   - `stage-cryptex --check`: `3,405` files (`7,527,329,357` bytes), `82` DSC files (`7,370,210,668` bytes).
   - `validate-userland`: all `iphone12,5-d431ap-24B156` guards verified against mounted `24B156` `OS.dmg` (`27.2.1` / `24B156`, `732` LaunchDaemons, `64` Setup controllers). `/sbin/launchd` has `48` bytes header slack (`sizeofcmds=4408`, `first_sect=0x1188`).
   - `donor-overlay --check`: identified **`18` donor files (`3,612,822` bytes)** — `13` files in `AGXMetalA12.bundle` (`3,211,939` B), `3` `com.apple.jetsamproperties.D321/D331/D331p.plist`, `2` `MTLCompiler.framework` `libmetal_boundscheck.a` (`32023`/`32024`).

---

## 3. `24B156` `dyld_shared_cache_arm64e` Virtual Memory Span vs `22H390`

### 3.1 `24B156` DSC Measurement (`Cryptex1,SystemOS`)

Commands run against mounted `141-10319-234.dmg`:
```sh
ipsw dyld info "$MNT_SYS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e"
python3 - "$DSC" # struct.unpack_from("<QQ", hdr, 0xE0) and 0x78, 0x1F0
```

Observed `ipsw dyld info` & raw header values:
```text
Magic             = "dyld_v1  arm64e"
Platform          = iOS
OS Version        = 27.2
Cache CPU         = AARCH64, ARM64e caps: USR00 (type: 0x0100000c, subtype: 0x80000002, reserved: 0x0)
Format            = 0 (NewFormatTLVs)
Max Slide         = 0x20000000 (ASLR entropy: 15-bits, 512MB)
Num Images        = 4759
Num SubCaches     = 79
Cache UUID        = 07EF4A9A-C939-3BEC-A8A7-0B100FE5813F
Shared Region     = 6GB, address: 0x180000000 -> 0x307948000

Raw header (+0x078) dyldInCacheMH     = 0x180483000
Raw header (+0x080) dyldInCacheEntry  = 0x1804889f0
Raw header (+0x0e0) sharedRegionStart = 0x0000000180000000 (6442450944)
Raw header (+0x0e8) sharedRegionSize  = 0x0000000187948000 (6569623552 bytes = 6.1184 GiB)
sharedRegionEnd                       = 0x0000000307948000
excessOver6GiB                        = 0x0000000007948000 (127172608 bytes = 121.28 MiB)
Raw header (+0x1f0) dynamicDataOffset = 0x0000000187944000, dynamicDataMaxSize = 0x4000
```

Subcache end mappings from `ipsw dyld info`:
- Primary cache `__TEXT`: `0x180000000`, size `0x000c0000` (`786 kB`)
- `.01` `__TEXT`: `0x180400000`, size `0x07d34000` (`131 MB`)
- `.76` `__TEXT_STUBS`: `0x2d001c000`, size `0x00048000` (`295 kB`)
- `.77.dylddata`: `0x2d0064000` .. `__LINKEDIT` `0x2de1c0000` + `0x8000` (`0x2de1c8000`)
- `.78.dyldreadonly`: `0x2de1c8000` .. `__LINKEDIT` `0x2de1cc000` + `0x8000` (`0x2de1d4000`)
- `.79.dyldlinkedit`: `__TEXT` `0x2de1d4000` (`16 kB`), `__LINKEDIT` `0x2de1d8000` size `0x2976c000` (`696 MB`, ends at **`0x307944000`**)
- `Dynamic Config`: `0x307944000 -> 0x307948000` (`16 kB`)
- `.symbols`: `__TEXT` `0x307948000`, size `0x00004000` (`16 kB`, mapped span through `0x30794c000`, while `sharedRegionSize` terminates at `0x307948000`).

### 3.2 Why `22H390` Kernel Fails vs `24B156` Kernel

In `22H390` (`kernelcache.release.iPhone11,2_4_6`), **`vm_shared_region_create`** (`0xfffffff007f9b390..0x498`) hardcodes `SHARED_REGION_BASE_ARM64` and `SHARED_REGION_SIZE_ARM64` to `6 GiB`:
```asm
0xfffffff007f9b390:  cmp   w27, w22              ; CPU_TYPE_ARM64
0xfffffff007f9b394:  b.ne  0xfffffff007f9b3d8
0xfffffff007f9b398:  mov   x24, #0x180000000     ; SHARED_REGION_BASE_ARM64 (6 GiB)
0xfffffff007f9b39c:  mov   x25, #0x180000000     ; SHARED_REGION_SIZE_ARM64 (6 GiB)
...
0xfffffff007f9b418:  mov   x0, x22               ; pmap
0xfffffff007f9b41c:  mov   x1, #0                ; min_offset = 0
0xfffffff007f9b420:  mov   x2, x24               ; max_offset = 0x180000000
0xfffffff007f9b424:  mov   w3, #0x1
0xfffffff007f9b428:  bl    0xfffffff007f524e8    ; vm_map_create(..., 0, 0x180000000, ...)
...
0xfffffff007f9b478:  str   x24, [x23, #0x20]
0xfffffff007f9b490:  stp   x25, x24, [x21, #0x38] ; sr_size / sr_base_address
0xfffffff007f9b494:  stp   x25, x24, [x21, #0x48]
```

And in **`vm_shared_region_map_file`** (`0xfffffff007f9c784`, called by `shared_region_map_and_slide_files` at `0xfffffff0083d5840` under syscall `#536` `shared_region_map_and_slide_2_np`):
```asm
0xfffffff007f9ce9c:  ldr   x8, [x23, #0x38]      ; sr_base_address = 0x180000000
0xfffffff007f9cea0:  str   x8, [sp, #0x60]
...
0xfffffff007f9d0cc:  ldr   x8, [x24]             ; mapping->sms_address
0xfffffff007f9d0d0:  ldr   x9, [sp, #0x60]       ; 0x180000000
0xfffffff007f9d0d4:  subs  x8, x8, x9            ; offset in shared region
0xfffffff007f9d0dc:  b.lo  0xfffffff007f9d510    ; EINVAL if < 0x180000000
...
0xfffffff007f9d168:  add   x1, sp, #0x88         ; &offset
0xfffffff007f9d16c:  and   x2, x8, x10           ; aligned mapping size
0xfffffff007f9d180:  mov   x0, x26               ; sr_sub_map (max_offset = 0x180000000)
0xfffffff007f9d190:  bl    0xfffffff007f58984    ; vm_map_enter(...)
```
When `24B156` `/usr/lib/dyld` invokes `___shared_region_map_and_slide_2_np` (`mov x16, #0x218; svc #0x80`, at `0x86b70` / `0x57064`) for the `.79.dyldlinkedit` mapping (`0x2de1d8000`, size `0x2976c000`), `offset + size = 0x15e1d8000 + 0x2976c000 = 0x187944000 > 0x180000000`, overflowing `sr_sub_map` (`KERN_NO_SPACE (3)` -> `w25 = 0xc` `ENOMEM` at `0xfffffff0083d58b8`..`0x8ec`).

By contrast, `24B156` `kc24.bin` (`0xfffffff00a2e5048..0xa0`) allows shared-region spans up to `0xfc0000000` (`63 GiB`) / `0x7180000000` depending on configuration:
```asm
0xfffffff00a2e5050:  mov   x9, #0x180000000
0xfffffff00a2e5054:  add   x9, x8, x9
0xfffffff00a2e5058:  mov   x10, #0xfc0000000
0xfffffff00a2e505c:  cmp   x8, x10
```

**Port Consequence:** Booting `24B156` userland on an unmodified `22H390` kernel cannot map the `24B156` shared cache unless the `22H390` kernel shared-region size cap (`0x180000000` -> `>= 0x18794c000` / `0x200000000`, taking care with ARM64e PMAP/ASLR/VM address layout checks in `vm_shared_region_create` and `0xfffffff00833c3e8` `shared_region_pager`/slide bounds) is patched as a runtime resolver patch.

---

## 4. `libsystem_kernel.dylib` & `dyld`: `mach_msg2_internal`, Syscalls, Mach Traps & MIG

### 4.1 `mach_msg2_internal` & `MACH64_POLICY_*` (`<< 32` vs `<< 48`)

Disassembly of `24B156` [`libsystem_kernel.dylib`](/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/libsystem_kernel.dylib) (`_mach_msg2_internal` at `0x23cbc82bc`) and `24B156` `/usr/lib/dyld` (`_mach_msg2_internal` at `0x1f5d4`, identical):
```asm
_mach_msg2_trap:
0x23cbc4ccc:  mov   x16, #-0x2f
0x23cbc4cd0:  svc   #0x80
0x23cbc4cd4:  ret

_mach_msg2_internal:
0x23cbc82f4:  mov   x24, x1               ; save option64
0x23cbc82fc:  mov   x27, #-0x441          ; clear bits 6 (0x40) and 10 (0x400) in low 32 bits
0x23cbc8300:  and   x1, x1, x27
0x23cbc8304:  bl    _mach_msg2_trap
...
; retry mask on error 0x10004005:
0x23cbc8364:  mov   x8, #-0x442
0x23cbc8368:  mov   x9, #-0x4442
0x23cbc836c:  csel  x28, x9, x8, eq
0x23cbc8374:  and   x1, x28, x24
0x23cbc8394:  bl    _mach_msg2_trap
```

Exhaustive scan across **all `290` call sites** of `_mach_msg2_internal` / `_mach_msg2_trap` in `24B156` `libsystem_kernel.dylib` (plus the 4 MIG callers inspected in `/usr/lib/dyld`):
- **`286` MIG RPC callers** in `libsystem_kernel.dylib` (and all 4 sampled in `dyld` at `0x71f0`, `0xe4a0`, `0x1ece4`, `0x1f4e4`) pass **`mov x1, #0x3; movk x1, #0x2, lsl #32`** (`option64 = 0x00000002_00000003`, bit `33` `MACH64_SEND_KOBJECT_CALL`).
- **`_mach_msg_overwrite`** (`0x23cbc8080`) sets only bit `32` (`orr x10, x27, #0x100000000` at `0x23cbc80f8`, `0x23cbc8118`) and bit `34` (`orr x1, x27, #0x400000000` at `0x23cbc81f8` / `0x23cbc821c`, `MACH64_MSG_VECTOR`).
- **Zero** userland call sites in `24B156` `libsystem_kernel.dylib` set any `option64` bit `>= 37`.

Comparison of XNU kernel trap `#47` (`mach_msg2`) in `KC22` (`0xfffffff007e83590`) vs `KC24` (`0xfffffff00a1eac34`):

| Aspect | `22H390` (`KC22`, `0xfffffff007e83590`) | `24B156` (`KC24`, `0xfffffff00a1eac34`) |
| --- | --- | --- |
| User entry allowlist mask (`option64`) | `0x0000001f_0fb6dbbf` (`\| 0x10000` if bit 16 set) at `0xfffffff007e835f4..0x604` | **Identical:** `0x0000001f_0fb6dbbf` (`\| 0x10000`) at `0xfffffff00a1eac9c..0xcac` |
| Kernel remap of bit 16 (`0x10000`) | `orr x8, x8, #0x4000000000000` (**bit 50**, `<< 48` range) at `0xfffffff007e8360c` | `orr x8, x8, #0x4000000000` (**bit 38**, `<< 32` range) at `0xfffffff00a1eacb4` |
| Kernel-internal `MACH64_POLICY_*` / hardened bits | Bits `51..57`: `bfi x8, x9, #0x33, #1`, `#0x10000000000000`, `#0x180000000000000`, `#0x380000000000000` | Bits `39..47`: `ubfiz x8, x8, #0x19, #0x20` (bit 39), `orr x8, x8, x16, lsl #0x28` (`<< 40`) |
| `MACH_SEND_MSG` bit `32..36` checks | Helper `0xfffffff007e71ab0`: masks `0x1600000000`, `0xd00000000 == 0x100000000` | Inline `0xfffffff00a1ead14..0xd38`: masks `0x1600000000`, `0xd00000000 == 0x100000000` |

**Conclusion:** Both `22H390` and `24B156` strip all userland `option64` bits outside `0x0000001f_0fb7dbbf` before inserting kernel-internal `<< 48` (in `22H390`) or `<< 32`/`<< 40` (in `24B156`) policy bits. **No `MACH64_POLICY_*` ABI incompatibility occurs between `24B156` userland and `22H390` XNU.**

### 4.2 BSD Syscall Table Diff (`KC22` vs `KC24` + `24B156` `libsystem_kernel.dylib`)

`ipsw --no-color kernel syscall` reports `558` entries (`#0..#557`) in both `KC22` (`bsd_syscall_table=0xfffffff007a2cff8`) and `KC24` (`bsd_syscall_table=0xfffffff007c390a8`). Disassembly of all `523` `svc #0x80` stubs in `24B156` `libsystem_kernel.dylib` found `458` BSD stubs and `61` Mach trap stubs (plus `__thread_set_tsd_base` using `0x80000000` magic). Exactly **10** entries differ in active-vs-`nosys`/`enosys` status:

| Syscall # | `22H390` (`KC22`) | `24B156` (`KC24`) | `24B156` `libsystem_kernel.dylib` Stub | Risk on `22H390` Kernel |
| ---: | --- | --- | --- | --- |
| `148` (`0x94`) | `nosys` (`narg=0`) | `pipe2(int *fildes, int flags)` (`narg=2, 8B`) | `_pipe2` | Returns `ENOSYS` / `SIGSYS` if invoked by `24B156` callers |
| `149` (`0x95`) | `nosys` (`narg=0`) | `sys_dup3(u_int from, u_int to, int flags)` (`narg=3, 12B`) | `_dup3` | Fails `dup3` calls if used instead of `fcntl(F_DUPFD_CLOEXEC)` |
| `164` (`0xa4`) | `nosys` (`narg=0`) | `funmount(int fd, int flags)` (`narg=2, 8B`) | `_funmount` | Fails descriptor-based unmounts |
| `214` (`0xd6`) | `nosys` (`narg=0`) | `fchflagsat(int fd, char *path, int flags, int flag)` (`narg=4, 16B`) | `_fchflagsat` | Fails `*at` flag updates if not falling back |
| `215` (`0xd7`) | `nosys` (`narg=0`) | `getumask(void)` (`narg=0, 0B`) | `_getumask` | Fails atomic umask reads if used |
| `246` (`0xf6`) | `nosys` (`narg=0`) | `aio_readv(user_addr_t aiocbp)` (`narg=1, 4B`) | `_aio_readv` | Fails vectored async read |
| `247` (`0xf7`) | `nosys` (`narg=0`) | `aio_writev(user_addr_t aiocbp)` (`narg=1, 4B`) | `_aio_writev` | Fails vectored async write |
| `249` (`0xf9`) | `nosys` (`narg=0`) | `fsctlat(int fd, const char *path, u_long cmd, caddr_t data, u_int options)` (`narg=5, 20B`) | `_fsctlat` | Fails `*at` `fsctl` operations |
| `352` (`0x160`) | `nosys` (`narg=0`) | `guarded_ftruncate_np(int fd, const guardid_t *guard, off_t length)` (`narg=3, 16B`) | `_guarded_ftruncate_np` | Fails guarded truncation |
| `535` (`0x217`) | `objc_bp_assist_cfg_np` | `enosys` | `_objc_bp_assist_cfg_np` | Removed in `24B156`; safe (`ENOSYS`) |

Top-end syscalls `#549 graftdmg` through `#557 sys_coalition_policy_get` match across both kernels.

### 4.3 Mach Trap Table & MIG Diff (`KC22` vs `KC24` + `24B156` `libsystem_kernel.dylib`)

`ipsw --no-color kernel mach` reports `128` trap slots in both `KC22` (`0xfffffff0079dee08`) and `KC24` (`0xfffffff007c08028`), with **1 functional diff**:
- **Trap `#63` (`-0x3f`) `mach_vm_reclaim_update_kernel_accounting_trap`**:
  - `22H390`: `0xfffffff007ed4c64` (`kern_invalid`, `munge=0x0, nargs=0`)
  - `24B156`: `0xfffffff00a1ea65c` (`munge=0xfffffff00a399650, nargs=3`)
  - Called by `24B156` `libsystem_kernel.dylib` (`-0x3f`); on `22H390` kernel returns `KERN_INVALID_ARGUMENT` / `kern_invalid`.

`ipsw --no-color kernel mig` diffs (`KC22` `0xfffffff00a3aca78` vs `KC24` `0xfffffff00acd4aa0`):
- **`mach_vm_subsystem` (`4800..4828` -> `4800..4830`, `max_sz` `4144` -> `8240`):**
  - `_Xmach_vm_region_recurse` (`4815`): `max_reply_msg` grew `144` -> `152` bytes (and `vm32` `3821` / `3822` grew `136` -> `144`). `24B156` `libsystem_kernel.dylib` `_mach_vm_region_recurse` (`0x23cbc5c24..0x30`) caps `*infoCnt` at `0x15` (`21` uint32 words = `84` B):
    ```asm
    0x23cbc5c24:  ldr   w9, [x5]
    0x23cbc5c28:  cmp   w9, #0x15
    0x23cbc5c2c:  mov   w10, #0x15
    0x23cbc5c30:  csel  w9, w9, w10, lo
    ```
    In `22H390` `_Xmach_vm_region_recurse` (`0xfffffff007f1d610..0x24`), XNU caps to `0x13` (`19` uint32 words = `76` B):
    ```asm
    0xfffffff007f1d610:  mov   w8, #0x13
    0xfffffff007f1d618:  ldr   w9, [x21, #0x14]
    0xfffffff007f1d61c:  cmp   w9, #0x13
    0xfffffff007f1d620:  csel  w8, w9, w8, cc
    0xfffffff007f1d624:  str   w8, [x19, #0x20]
    ```
    `22H390` clamps cleanly rather than rejecting, though trailing 2 `uint32` fields (`words [19..20]`) expected by `24B156` callers are not populated.
  - Changed/added `mach_vm` routines explicitly invoked by `24B156` `libsystem_kernel.dylib` (disassembled via `otool -tV` from `extracted/libsystem_kernel.dylib`):
    - `4822` (`0x12d6`) `_mach_vm_deferred_reclamation_buffer_allocate` (`0x23cbed874`): `send_size=0x28`, `rcv_size=0x3c`, `KC22 argc=04 max_reply_msg=52` -> `KC24 argc=05 max_reply_msg=60` (wired to `_Xmach_vm_deferred_reclamation_buffer_init`).
    - `4823` (`0x12d7`) `_mach_vm_deferred_reclamation_buffer_flush` (`0x23cbed9e0`): `send_size=0x24`, `rcv_size=0x3c`, `KC22 argc=02 max_reply_msg=44` -> `KC24 argc=04 max_reply_msg=60` (wired to `_..._synchronize`).
    - `4826` (`0x12da`) `_mach_vm_deferred_reclamation_buffer_resize` (`0x23cbedb50`): `send_size=0x24`, `rcv_size=0x3c`, `KC22 argc=02 max_reply_msg=44` -> `KC24 argc=04 max_reply_msg=60`.
    - `4828` (`0x12dc`) `_mach_vm_deferred_reclamation_buffer_query` (`0x23cbedf20`): `send_size=0x18`, `rcv_size=0x3c`, **not present in `KC22`**.
    - `4829` (`0x12dd`) `__kernelrpc_mach_vm_reallocate` (`0x23cbee084`): `send_size=0x50`, `rcv_size=0x34`, `KC24 argc=12 max_reply_msg=52`, **not present in `KC22`** (`MIG_BAD_ID` on `22H390`).
  - Also drifted in `KC24` MIG tables: `4824` removed, `4827` `max_reply_msg 4144 -> 8240`; `mach_host` `+235`; `is_iokit` `+_Xio_service_open` (`2815`) and `+2891`; `thread_act` `+3632`, `+3633`; `vm32_map` `+3833`; `memory_entry` `+4903`, `+4904`; `processor_set` `-4006`, `-4008`; new subsystem `866900..866902`.

---

## 5. `AppleKeyStore` (`aks_unlock_bag`) Selector & `scalarInputCount`

### 5.1 `24B156` Userland (`AppleKeyStore.framework`)
From [`AppleKeyStore`](/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/AppleKeyStore):
- `_aks_unlock_bag` (`0x243350538`) sets `x3 = #0x0` (`b __aks_unlock_bag`); `_aks_unlock_bag_with_acm` (`0x243350a6c`) sets `w3 = #0x1` (`b __aks_unlock_bag`); `_aks_unlock_bag_with_options` (`0x243350a74`) branches directly to `__aks_unlock_bag`.
- `__aks_unlock_bag` (`0x2433509b0`):
```asm
0x2433509f0:  and   x8, x19, #0x1
0x2433509f4:  sxtw  x9, w22
0x2433509f8:  stp   x9, x21, [sp, #0x20]
0x2433509fc:  sxtw  x9, w20
0x243350a00:  stp   x9, x8, [sp, #0x30]
0x243350a04:  str   x19, [sp, #0x40]
0x243350a08:  stp   xzr, xzr, [sp]
0x243350a0c:  add   x2, sp, #0x20          ; uint64_t scalarInput[5]
0x243350a10:  mov   w1, #0xc               ; selector = 12 (0xc)
0x243350a14:  mov   w3, #0x5               ; scalarInputCount = 5
0x243350a18:  mov   x4, #0x0
0x243350a1c:  mov   x5, #0x0
0x243350a20:  mov   x6, #0x0
0x243350a24:  mov   x7, #0x0
0x243350a28:  bl    0x2480e3af0            ; -> _IOConnectCallMethod (0x18f5797cc)
```
Stub verification directly from `dyld_shared_cache_arm64e.45` at `0x2480e3af0`:
- Words `['0xd0a3a4b0', '0x911f3210', '0xd61f0200']` decode to `ADRP + ADD + BR X16` targeting **`0x18f5797cc`** (`_IOConnectCallMethod` in `/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit`).

### 5.2 Kernel Comparison (`KC22` vs `KC24` `AppleSEPKeyStore`)
- **`22H390` `KC22`** (`com.apple.driver.AppleSEPKeyStore`, selector `12` at `0xfffffff00935bf44`):
```asm
0xfffffff00935bf48:  ldr   w8, [x20, #0x28]   ; args->scalarInputCount
0xfffffff00935bf4c:  cmp   w8, #0x3           ; MUST equal 3
0xfffffff00935bf50:  b.ne  0xfffffff00936226c ; returns kIOReturnBadArgument (0xe00002c2)
```
- **`24B156` `KC24`** (`com.apple.driver.AppleSEPKeyStore`, `AKSUserClient::externalMethod` at `0xfffffff00912bdc0`):
  `0xfffffff00912be18: subs w28, w1, #0x1` indexes jump table `0xfffffff009134378` (base `0xfffffff00912beac`). For selector `12`, index `w28 = 11` jumps to `0xfffffff00912d9b8`:
```asm
0xfffffff00912d9bc:  ldr   w8, [x19, #0x28]   ; args->scalarInputCount
0xfffffff00912d9c0:  cmp   w8, #0x3
0xfffffff00912d9c4:  b.eq  0xfffffff009130be0
0xfffffff00912d9c8:  cmp   w8, #0x4
0xfffffff00912d9cc:  b.eq  0xfffffff009130bb4
0xfffffff00912d9d0:  cmp   w8, #0x5
0xfffffff00912d9d4:  b.ne  0xfffffff009131ec4 ; kIOReturnBadArgument (0xe00002c2)
```

**Port Consequence:** Calling `24B156` `aks_unlock_bag*` against `22H390` `AppleSEPKeyStore` fails unconditionally with `0xe00002c2` (`kIOReturnBadArgument`), directly impacting `l8sepbag`, `keybagd`, and `ctkd` unless shimmed (`scalarInputCount: 5 -> 3` in userland or kext patch).

---

## 6. `IOMobileFramebuffer` (`SwapEnd`) Struct Size

### 6.1 `24B156` Userland (`IOMobileFramebuffer.framework`)
From [`IOMobileFramebuffer`](/Users/tretrauit/Documents/code/firmware-research/24B156/cryptex-sys/extracted/IOMobileFramebuffer):
- `_IOMobileFramebufferSwapEnd` (`0x22d459750`) calls `_kern_SwapEnd` (`0x22d459334`):
```asm
0x22d45934c:  ldr   w0, [x0, #0x14]
0x22d459350:  add   x2, x19, #0x18         ; inputStruct
0x22d459354:  mov   w1, #0x5               ; selector = 5
0x22d459358:  mov   w3, #0x6e0             ; inputStructCnt = 0x6e0 (1,760 bytes)
0x22d45935c:  mov   x4, #0x0
0x22d459360:  mov   x5, #0x0
0x22d459364:  bl    0x2301199f0            ; -> _IOConnectCallStructMethod (0x18f579620)
```
- `_kern_SwapBegin` (`0x22d4591cc`): clears `0x6e0` bytes at `x19 + 0x18` (`0x22d459238` / `bzero`) and calls `0x230116410` -> `0x18f57937c` (`_IOConnectCallScalarMethod`) on selector `4`.
- Both DSC stubs were directly verified in `dyld_shared_cache_arm64e.39`:
  - `0x2301199f0` (`['0x90afa310', '0x91188210', '0xd61f0200']`) -> `0x18f579620` (`_IOConnectCallStructMethod`)
  - `0x230116410` (`['0xf0afa310', '0x910df210', '0xd61f0200']`) -> `0x18f57937c` (`_IOConnectCallScalarMethod`)

### 6.2 Kernel Comparison (`KC22` vs `KC24` `IOMobileGraphicsFamily`)
- **`22H390` `KC22`** (`com.apple.iokit.IOMobileGraphicsFamily`, `IOExternalMethodDispatch` table at `0xfffffff007d82820`, 24-byte entries):
  - `sel[3]`: `scalarIn=2, structIn=0x0, scalarOut=1, structOut=0x0`
  - `sel[4]` (`SwapBegin`): `scalarIn=0, structIn=0x0, scalarOut=1, structOut=0x0`
  - **`sel[5]` (`SwapEnd`)**: `ptr=0x8030bcad02b79a9c, scalarIn=0, structIn=0x514 (1,300), scalarOut=0, structOut=0x0`
- **`24B156` `KC24`** (`com.apple.iokit.IOMobileGraphicsFamily`, `__DATA_CONST` table around `0xfffffff00802f4d8..0x578`, 40-byte entries):
  - `@0xfffffff00802f500` (`sel[4]`): `ptr=0x8050bcad02a71e34, scalarIn=0, structIn=0x0, scalarOut=1, structOut=0x0`
  - **`@0xfffffff00802f528` (`sel[5]` `SwapEnd`)**: `ptr=0x8050bcad02a71e78, scalarIn=0, structIn=0x6e0 (1,760), scalarOut=0, structOut=0x0` (`kc24.bin` code also uses `mov w2, #0x6e0` / `mov w1, #0x6e0` at `0xfffffff009a86d50`, `0xfffffff009a87f74`, `0xfffffff009a8c834`, `0xfffffff009a8c98c`).

**Port Consequence:** `24B156` `IOMobileFramebuffer` sends `0x6e0` (`1,760`) bytes to `selector 5` (`+460` bytes over `22H390`'s `0x514` = `1,300`), causing `22H390` `IOMobileGraphicsFamily` to reject every frame commit with `kIOReturnBadArgument` (`0xe00002c2`) unless shimmed.

---

## 7. Real `hybrid_rootfs.py` Runs & `/sbin/launchd` Measurements

### 7.1 `stage-cryptex --check` (`Cryptex1,SystemOS` + `Cryptex1,AppOS`)

Command:
```sh
python3 /Users/tretrauit/Documents/code/Liter8/scripts/hybrid_rootfs.py stage-cryptex \
  --cryptex-os "$MNT_SYS" --cryptex-app "$MNT_APP" --staging-dir "$STAGE_TMP/Preboot" --check
```
Exit code `0`, observed JSON summary:
- `schema`: `1`, `checkOnly`: `true`, `omit_cryptex1_canary`: `true`
- `cryptexOS` (`targetSubpath: "Cryptexes/OS"`): `directoryCount: 893`, `fileCount: 2250`, `symlinkCount: 2`, `totalBytes: 7508907253`
- `cryptexApp` (`targetSubpath: "Cryptexes/App"`): `directoryCount: 153`, `fileCount: 1155`, `symlinkCount: 0`, `totalBytes: 18422104`
- `totalFileCount`: **`3405`**, `totalBytes`: **`7527329357`**
- `dsc` (`System/Library/Caches/com.apple.dyld`):
  - `fileCount`: **`82`**, `totalBytes`: **`7370210668`**
  - `primaryFile`: `System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e`, `primarySize`: `802816`, `primaryHeaderBytesHashed`: `65536`
  - `primaryHeaderSHA256`: `e73751da20f9479533c87d0c5a5140b1116c3e0c130b5a6cbe6704ccccc5f0ad`
  - `metadataSHA256`: `fcf37c9ff48ca669bd17332a790431aa374c85b4439ef8c2df1d47912424c36f`
  - Boundary subcache digests (first & last of 82):
    - `dyld_shared_cache_arm64e`: `802816` B, header `e73751da20f9479533c87d0c5a5140b1116c3e0c130b5a6cbe6704ccccc5f0ad`
    - `dyld_shared_cache_arm64e.01`: `131547136` B, header `20090e34de7c592178bdf00e9ae93451aa9de62c3e07518404ad1a4314b4cb05`
    - `dyld_shared_cache_arm64e.77.dylddata`: `169574400` B, header `bbf73dcb4373b5dab1fa6498abb9f239f4db21eb69b40b65ee6fcd96b9265c5b`
    - `dyld_shared_cache_arm64e.78.dyldreadonly`: `65536` B, header `4d04f537606fe84e4b5eded855ffe3f43a66a7b55b8bbde886c06bfa5163ca05`
    - `dyld_shared_cache_arm64e.79.dyldlinkedit`: `697024512` B, header `3df155645e7b1b675c9f4450168d08627eea7507625b4500d35cf9a1fc175d7e`
    - `dyld_shared_cache_arm64e.atlas`: `3095916` B, header `dbaed514f0ba4da88d040884fca0ab25336a314590497ed56ffbf6b914a3e96d`
    - `dyld_shared_cache_arm64e.symbols`: `1247789056` B, header `88e83705942d33a17bff73a7a8a615b371f55299171127af9f7cb91f1308dfe6`
- Also confirmed in mounted `24B156` `OS.dmg`: `System/Cryptexes/App -> ../../private/preboot/Cryptexes/App`, `OS -> ../../private/preboot/Cryptexes/OS`, `Supplemental -> ../../private/preboot/Cryptexes/Supplemental`.

### 7.2 `validate-userland` (`24B156` `OS.dmg` Guards) & `/sbin/launchd` Header Slack

Command:
```sh
python3 /Users/tretrauit/Documents/code/Liter8/scripts/hybrid_rootfs.py validate-userland \
  --rootfs "$MNT24" \
  --launchd-sha 0776cff26027264644dbf7a36049e8bc9c10fa296a787d1c62f174ccccaf40d3 \
  --launchd-cache-sha 6f354c7a3e47c45ac08b59c38b97193d1a261e05944f9bfa4ca406663dc7a0cf \
  --launchd-cache-daemons 732 \
  --setup-methods 64 \
  --patch-setup /Users/tretrauit/Documents/code/Liter8/device/patch_setup.py \
  --product-version 27.2.1 \
  --build 24B156
```
Observed output (exit code `0`):
```json
{
  "build": "24B156",
  "launchdCacheDaemonCount": 732,
  "launchdCacheSHA256": "6f354c7a3e47c45ac08b59c38b97193d1a261e05944f9bfa4ca406663dc7a0cf",
  "launchdSHA256": "0776cff26027264644dbf7a36049e8bc9c10fa296a787d1c62f174ccccaf40d3",
  "productVersion": "27.2.1",
  "rootfsMount": "/private/tmp/l8-os24.lI8JR0",
  "setupControllerMethodCount": 64,
  "setupVerified": true
}
```
Additionally measured on the mounted `OS.dmg`s:
- `24B156` `/sbin/launchd`: `platform=2`, `minos=27.2.0`, `sdk=27.2.0`, `ncmds=27`, `sizeofcmds=4408`, `hdr_end=0x1158`, `first_sect=0x1188` -> **`48` bytes Mach-O header slack** (vs `22H390` `/sbin/launchd`: `minos=18.7.0`, `sdk=18.7.3`, `ncmds=20`, `sizeofcmds=3160`, `hdr_end=0xc78`, `first_sect=0xc88`, **`16` bytes slack**).
- `24B156` `/System/Library/CoreServices/SystemVersion.plist`: `ProductName="iPhone OS"`, `ProductVersion="27.2.1"`, `ProductBuildVersion="24B156"`, `BuildID="7690904A-D9BF-11F1-A8DE-000C3E49B6DB"`, `SystemImageID="10B1DEB5-BAEF-4D3B-BAD0-E766AFB166EB"`.

### 7.3 `donor-overlay --check` (`22H390` Boot Rootfs + `24B156` Userland Rootfs)

Command:
```sh
python3 /Users/tretrauit/Documents/code/Liter8/scripts/hybrid_rootfs.py donor-overlay \
  --boot-rootfs "$MNT22" --userland-rootfs "$MNT24" --check
```
Exit code `0`. Summary: **`donorFileCount: 18`**, **`donorTotalBytes: 3,612,822`**.
Notable hardware observation: `22H390` ships **`AGXMetalA12.bundle`** (not `AGXMetalG11*.bundle`), matching `hybrid_rootfs.py`'s `AGXMetalG11*.bundle` / `AGXMetalA12*.bundle` pattern, while `24B156` (`d421ap`/`d431ap` A13) lacks `AGXMetalA12.bundle` (`presentInBoth: []`).

| Category | Relative Path | Size (B) | `22H390` Boot SHA-256 |
| --- | --- | ---: | --- |
| `agx_metal_bundle` | `System/Library/Extensions/AGXMetalA12.bundle/AGXMetalPerfCountersExternal.plist` | `268883` | `7df06c99689f787c8f6807caf470bd3a8275753dcf94f89ef1d71072d01efbb3` |
| `agx_metal_bundle` | `System/Library/Extensions/AGXMetalA12.bundle/AGXMetalStatisticsExternalA12-counters.plist` | `50928` | `8f25cf732d0f2f5c2d0f448aff14838a3b78cf055dbde99419848be3d02dbd0b` |
| `agx_metal_bundle` | `System/Library/Extensions/AGXMetalA12.bundle/AGXMetalStatisticsExternalA12-derived.js` | `85418` | `d0beaadc4ff14c2caf27813ed165698dfe1c8d2f97758d6431b6dc017bdb9a8c` |
| `agx_metal_bundle` | `System/Library/Extensions/AGXMetalA12.bundle/AGXMetalStatisticsExternalA12X-counters.plist` | `50981` | `0360d4fa798848796a559dd3ffa0ef00346aee7f2a47da045d7ef3082c63c921` |
| `agx_metal_bundle` | `System/Library/Extensions/AGXMetalA12.bundle/AGXMetalStatisticsExternalA12X-derived.js` | `85452` | `e57972fc6e39f02549751918ebc471ee07f2337d28cc6e956a81411fc20c3e6c` |
| `agx_metal_bundle` | `System/Library/Extensions/AGXMetalA12.bundle/Info.plist` | `841` | `8c7e99445ed62b77d5cc9ebe90d57a736eef6033496f5446bb1599921004046b` |
| `agx_metal_bundle` | `System/Library/Extensions/AGXMetalA12.bundle/_CodeSignature/CodeResources` | `2467` | `3c727b0f043e463c0227db49cef54c5567715986d08a46c98923c9bb73585e5a` |
| `agx_metal_bundle` | `System/Library/Extensions/AGXMetalA12.bundle/ds.g11p` | `1143472` | `6cac1a0ee836c57a4a71581d76448c0e3445a7ba93aafb21c278e494523ca698` |
| `agx_metal_bundle` | `System/Library/Extensions/AGXMetalA12.bundle/ei_rt.metallib` | `185396` | `fb2dc8fa29cdacae5f0f5678885536b8148ebf57b9d33cc24e51454bfa5c2195` |
| `agx_metal_bundle` | `System/Library/Extensions/AGXMetalA12.bundle/metal_rt.metallib` | `1233104` | `379bd75bc7aea9c7fe82b938e3adacad09e73fb4e11d6ac7973a4316810370c2` |
| `agx_metal_bundle` | `System/Library/Extensions/AGXMetalA12.bundle/metal_rt_precise.metallib` | `46082` | `a056c24cef7e3581abe9b5ebc87df3e7690189cbb79c076a78fcc7e32eefcae4` |
| `agx_metal_bundle` | `System/Library/Extensions/AGXMetalA12.bundle/raytracing_rt.metallib` | `40852` | `3ba31628967073c2988db7701d1c97b31dfac93da602a5d378903b03a65e0486` |
| `agx_metal_bundle` | `System/Library/Extensions/AGXMetalA12.bundle/vft_rt.metallib` | `18063` | `ae9676e061b2cf44a8b67964501b6679d1c62b8c2cee9e831522ef3b91b6f01c` |
| `jetsam_properties` | `System/Library/LaunchDaemons/com.apple.jetsamproperties.D321.plist` | `120871` | `f1a52dfa4300a5237726b64b5257d25e31c856e7ffd00871a91f49006888cbef` |
| `jetsam_properties` | `System/Library/LaunchDaemons/com.apple.jetsamproperties.D331.plist` | `120878` | `254110cc3342415dd07a26bbd5a801e39684dd948e706d441779987041fc1ca8` |
| `jetsam_properties` | `System/Library/LaunchDaemons/com.apple.jetsamproperties.D331p.plist` | `120878` | `30e50f468aaa678f1cf5214dcace827c19ae97f3039a65a3ef7ed046c22528a7` |
| `mtl_compiler_framework` | `System/Library/PrivateFrameworks/MTLCompiler.framework/Versions/32023/libmetal_boundscheck.a` | `19136` | `fa2cc10dfbba0faa236d3bb34602badb12ad69504fc62d41a55f7eb9a2544941` |
| `mtl_compiler_framework` | `System/Library/PrivateFrameworks/MTLCompiler.framework/Versions/32024/libmetal_boundscheck.a` | `19120` | `717e74794ad52b85decb25068c7ac35716a4f1c1360af249b91ce1e7f977cf76` |

Additional deltas reported in `donor-overlay --check` (not staged into `donorFiles`, tracked cleanly in JSON):
- `jetsamProperties` (`status: "multi_board_candidates"`): `userlandOnly` in `24B156`: `com.apple.jetsamproperties.D421.plist` (`129,733` B, `9e17c8df7bb987c20904144f91dc87ee469e8f5bed1150450ac7ddd889b616fb`) and `com.apple.jetsamproperties.D431.plist` (`129,733` B, `d197b17b4ec1cf7904d131485f4f3fecd2191114ae06b20008c9a453d16c8cd7`).
- `mtlCompiler` (`hasDelta: true`, `status: "delta"`):
  - `modifiedFromBoot` (`bootSize: 790`, `bootSHA256: efc66585aa3d7da42eda8f82c1e817777396cb94b5084330981250d84dc30057` -> `userlandSize: 746`, `userlandSHA256: 4fa156ba4aa7ce9967f2b7a5c39757c9b0397460d01050155fdd9258fb374260`) on `MTLCompiler.framework/Info.plist`, `Versions/32023/Info.plist`, `Versions/32024/Info.plist`.
  - `onlyInUserland`: `libmetal_boundscheck_32023.a` (`19,184` B, `da7aab3516045c0af1d27f88b1fd40c9761307eb1338bb1e74bda246323bf97d`), `libmetal_boundscheck_32024.a` (`34,144` B, `66110c1affd6907ece1de5bc5ab9025ff7679ddd4330b6f31628ef11054d2a53`), `libmetal_boundscheck_32026.a` (`34,144` B, `66110c1affd6907ece1de5bc5ab9025ff7679ddd4330b6f31628ef11054d2a53`).
