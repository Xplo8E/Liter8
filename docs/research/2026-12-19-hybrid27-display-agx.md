# Hybrid iOS 27 (`24B156`) on `22H390` (`iPhone11,6` / `d331pap`) Display & AGX Bring-Up

Date: 2026-12-19  
Target: `iPhone11,6` (`d331pap`, A12) booting `24B156` (iOS 27.2.1) Cryptex/userland above `22H390` (iOS 18.7.12) kernel  
Track: `display-agx` (Track A)

## Summary

1. **Primary `AGXMetalA12` failure (`(segment '__AUTH' vm address out of order)`) — Root-caused & fixed on `/tmp`:**
   - The `AGXMetalA12` Mach-O failing `dlopen("/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12")` in `backboardd` was a **raw `dyld_shared_cache` slice** (`MH_DYLIB_IN_CACHE`) with unaligned, out-of-order DSC VM addresses, missing `LC_DYLD_CHAINED_FIXUPS` / `LC_CODE_SIGNATURE`, `8,039` out-of-bounds cross-image branches, `132` DSC-direct (`0xc000000f`) `__objc_methlist` tables (`2,700` methods), `150` external selector `ADRP+ADD` pairs, stale `LC_DYSYMTAB`, and `OptimizedByDyld` (`0x08`) in `__objc_imageinfo`.
   - The `22H390` OS rootfs (`boot_rootfs`) does **not** carry `/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12` at all (it only carries the 13 supporting resource/plist/metallib files in `AGXMetalA12.bundle`). The `AGXMetalA12` Mach-O binary resides in `22H390` `Cryptex1,SystemOS` under `/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e*`.
   - Implemented deterministic Mach-O auditor/fixer/DSC reconstructor in [`scripts/hybrid_macho_fix.py`](../../scripts/hybrid_macho_fix.py) with unit tests in [`Tests/test_hybrid_macho_fix.py`](../../Tests/test_hybrid_macho_fix.py).
   - Live `/tmp` testing on the booted `24B156`-on-`22H390` `iPhone11,6` proved the reconstructed `AGXMetalA12` passes `dlopen` / `NSBundle` load, resolves `AGXPrincipalDevice` / `AGXA12Device`, instantiates `Apple A12 GPU` via `AGXAccelerator`, executes `[dev initLimits]`, `[dev initFeatureQueries]`, and compiles Metal source via `[dev newLibraryWithSource:...]`.

2. **Follow-on P0 blocker uncovered by live probe — `22H390` `IOGPUFamily` vs `24B156` `IOGPU.framework` ABI mismatch (Root-caused & bridged in [`Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOGPUResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOGPUResolver.swift)):**
   - `MTLCreateSystemDefaultDevice()` buffer/resource/queue creation fails (`newBufferWithLength:`, `newTextureWithDescriptor:`, `newHeapWithDescriptor:` return `nil`; `newCommandQueue` segfaults dereferencing `[nil->_res + 0x18]` after internal buffer creation returns `nil`).
   - Four breaking ABI deltas measured between `22H390` `com.apple.iokit.IOGPUFamily` (`56` selectors) and `24B156` `IOGPUFamily` / `IOGPU.framework` (`55` selectors):
     1. **`IOGPUDeviceUserClient` externalMethod selector shift (`-1` for `sel >= 6`):** `22H390` has 56 entries (`0..55`) including `sel=6` (`_IOGPUDeviceCreateWithAPIProperty`), which `24B156` removed, shifting `22H390` selectors `7..55` down to `6..54` (`sel >= 55` routes to `IOUserClient::externalMethod`).
     2. **`s_new_command_queue` (`24B156` `sel=6` -> `22H390` `sel=7`) variable structure input size:** `24B156` sets `checkStructureInputSize = 0xFFFFFFFF` (`>= 0x408`), whereas `22H390` fixed `0x408` in both dispatch tables.
     3. **`s_submit_command_buffers` (`24B156` `sel=25` -> `22H390` `sel=26`) scalar output:** `24B156` `_IOGPUCommandQueueSubmitCommandBuffers` passes `scalarOutputCount = 1`, which `22H390` (`checkScalarOutputCount = 0`) rejects with `kIOReturnBadArgument`.
     4. **`IOGPUNewResourceReturnData` output struct growth (`0x50 + extra -> 0x58 + extra`):** `24B156` inserts an 8-byte zeroed field at `+0x18`, shifting `+0x18..+(0x50 + extra - 1)` down by `+8` bytes.
   - `DYLD_INTERPOSE` cannot intercept DSC-internal `IOGPU -> IOKit` calls (`ADRP+ADD+BR` direct stubs). Implemented `KernelHybridIOGPUResolver` (`kernel-hybrid-iogpu`, `50` `PatchRecord`s) with [`Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridIOGPUResolverTests.swift`](../../Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridIOGPUResolverTests.swift) (`4/4` passed in release mode, strictly disjoint from all 5 sibling hybrid resolvers on `22H390`).

3. **`KernelHybridIOMFBResolver` (`0x6e0 -> 0x514` `s_swap_end` shim) — Tested & CLI-registered:**
   - Added [`Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridIOMFBResolverTests.swift`](../../Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridIOMFBResolverTests.swift) (`5/5` passing in release mode, including exact `22H390` kernelcache resolution & idempotent re-apply).
   - Registered `"hybrid-iomfb"` in [`Sources/Liter8CLI/PatchCommands.swift`](../../Sources/Liter8CLI/PatchCommands.swift) and [`Sources/Liter8CLI/Support.swift`](../../Sources/Liter8CLI/Support.swift). (`KernelPlanResolvers.swift` left unmodified for central coordinator wiring.)

---

## 1. `AGXMetalA12` Failure & Donor Overlay / Rootfs Audit

### 1.1 Root Cause of `(segment '__AUTH' vm address out of order)`

Auditing the captured `AGXMetalA12` Mach-O (`scratch/apple_logo_diag/AGXMetalA12`) with `audit_macho` revealed every structural defect left behind by raw DSC extraction:

- `MH_DYLIB_IN_CACHE` (`0x80000000`) flag set in `mach_header_64.flags`, causing `dyld4` / `libobjc` cache assumptions to misfire on a standalone bundle.
- Non-16 KiB-aligned (`page_size = 0x4000`) and non-monotonic segment VM addresses reflecting original shared-cache region placement (`__AUTH 0x26a677f90 < 0x26e28a6e8`, `__DATA 0x267aed0c0 < 0x26a67bf90`).
- Absent `LC_DYLD_CHAINED_FIXUPS` and absent `LC_CODE_SIGNATURE`.
- `8,039` direct `__TEXT,__text` branches targeting external functions across the `22H390` DSC (`OOB` relative to the extracted bundle).
- `132` DSC-direct (`flags = 0xc000000f`) `__objc_methlist` relative selector tables covering `2,700` methods (pointing into shared-cache selector strings rather than local `__objc_selrefs` offsets), plus `150` external `ADRP+ADD` selector references and `10,962` internal / `5,572` external `ADRP` references.
- Stale `LC_DYSYMTAB` indirect symbol table and `__objc_imageinfo` `flags = 0x59` (`OptimizedByDyld` bit `0x08` set), which caused `libobjc.A.dylib` to crash at `0x19409a14c` / `0x19409bf60` even after fixing segment order alone.

### 1.2 Donor Overlay & `22H390` Rootfs / DSC Audit

- **Staged `donor-overlay` (`work-d331pap-hybrid27/hybrid-bundle/donor-overlay`, per `hybrid-overlay-manifest.json`):** Contains `0` Mach-O executables — only the 13 supporting `AGXMetalA12.bundle` files (`ds.g11p`, `.metallib` archives, counter plists/JS, `Info.plist`, `_CodeSignature/CodeResources`), 2 `MTLCompiler.framework` `.a` static archives, and 3 jetsam plists.
- **`22H390` `boot_rootfs` (`os-dec`) Mach-Os:** `27` Mach-Os present; `audit_tree` reported `0` layout/DSC issues across all `27`.
- **`22H390` `Cryptex1,SystemOS` DSC GPU bundles (`reconstruct_dsc_macho`):**
  - `/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12`: reconstructed cleanly (`4,985,568` bytes, SHA-256 `934e39d982481a337efc897c94d43f6a571d27dea513ccf38b4fd13707b0bc75`, `ok=True`, `issues=[]`, `oob_branches_patched=8039`, `oob_stubs_created=214`, `auth_stubs_retargeted=255`, `objc_stubs_retargeted=887`, `methlist_entries_converted=2700`, `extra_selrefs=0`, `internal_adrp_relocated=10962`, `external_adrp_relocated=5572`, `chained_fixups=10342`, `chained_imports=498`).
  - `/System/Library/Extensions/AGXGPURawCounterBundle.bundle/AGXGPURawCounterBundle`: reconstructed cleanly (`ok=True`, `69` OOB branches, `17` stubs, `36` methlists, `273` chained fixups).
  - `/System/Library/Extensions/AppleMetalGLRenderer.bundle/AppleMetalGLRenderer` (OpenGL ES): fails closed cleanly (`unclassified external slide_info5 pointer at __AUTH_CONST 0x26df0c5d0 -> 0x26ae1ebc8`) — left untouched unless ES rendering is needed later.

### 1.3 Host Tooling Implementation ([`scripts/hybrid_macho_fix.py`](../../scripts/hybrid_macho_fix.py))

Public API exported by `scripts/hybrid_macho_fix.py`:

- `HybridMachOError(WorkflowError)`
- `audit_macho(source: bytes | bytearray | Path | str, *, page_size: int = 0x4000) -> dict[str, Any]`
- `audit_tree(root: Path | str, *, page_size: int = 0x4000) -> list[dict[str, Any]]`
- `fix_macho_segment_layout(source: bytes | bytearray | Path | str, output_path: Path | str | None = None, *, page_size: int = 0x4000, codesign: bool = True, identifier: str | None = None) -> dict[str, Any]`
- `reconstruct_dsc_macho(dsc_dir: Path | str, image_path: str, output_path: Path | str, *, extracted_macho: Path | str | None = None, page_size: int = 0x4000, codesign: bool = True, identifier: str | None = None) -> dict[str, Any]`
- CLI entrypoints (`python3 scripts/hybrid_macho_fix.py`):
  - `audit <target>`
  - `fix-layout <input> <output>`
  - `reconstruct-dsc --dsc-dir <dir> --image <path> --output <path> [--extracted ...]`

Design guarantees verified in [`Tests/test_hybrid_macho_fix.py`](../../Tests/test_hybrid_macho_fix.py):
- Deterministic monotonic 16 KiB-aligned segment layout (`__TEXT`, `__DATA_CONST`, `__AUTH_CONST`, `__AUTH`, `__DATA`, `__DATA_DIRTY`, `__LINKEDIT`).
- Fail-closed checks on truncated headers/commands, split 4 KiB-only `ADRP` page alignments after relocation, unclassified slide pointers, missing DSC targets, and symlinked/uncontained outputs.
- Rebuilds `LC_DYLD_CHAINED_FIXUPS`, `LC_SYMTAB`, `LC_DYSYMTAB`, clears `MH_DYLIB_IN_CACHE` / `OptimizedByDyld`, and re-signs ad-hoc with `/usr/bin/codesign`.

---

## 2. Live iPhone `/tmp` Verification & Follow-On `IOGPU` ABI Mismatch

### 2.1 Live `AGXMetalA12` Probe Results (`/tmp/AGXMetalA12.bundle` on booted `24B156` / `22H390`)

- **Important bundle packaging detail (`ds.g11p`):** All 13 supporting files from `donor-overlay/System/Library/Extensions/AGXMetalA12.bundle/` must be **copied as regular files**, never symlinked. `_MTLPipelineCache initWithFilePath:readOnly:deviceInfo:` opens `ds.g11p` with `O_NOFOLLOW` and fails with `Failed to open pipelinedata file` on symlinks.
- Observed on device (`iPhone11,6`, non-destructive probes in `/tmp`, no changes to `/System` or `/usr/lib`):
  - `[NSBundle bundleWithPath:"/tmp/AGXMetalA12.bundle"] load` -> `load=1 err=none`
  - `principalClass` -> `AGXPrincipalDevice`; `AGXBuffer` responds with `27` ObjC methods
  - `IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AGXAccelerator"))` -> `5643` (`MetalPluginName=AGXMetalA12`, `MetalPluginClassName=AGXA12Device`)
  - `[[AGXA12Device alloc] initWithAcceleratorPort:5643]` -> succeeds (`Apple A12 GPU`, `maxBufferLength=2147483648`)
  - `[dev initLimits]` & `[dev initFeatureQueries]` -> succeed (`maxTextureWidth2D=16384`, `supportsFamily Apple4=1 Apple5=1 Apple6=0`) — note `Metal.framework`'s `_MTLAddDevice` invokes these during `MTLCreateSystemDefaultDevice()`
  - `[dev newLibraryWithSource:...]` -> succeeds (`lib=0x84ac4c1c0 err=none`), proving the Metal compiler runtime (`MTLCompiler.framework` + `.metallib` + `AGXMetalA12`) loads and compiles MSL kernels on device.

### 2.2 Follow-On P0 Blocker: `IOGPUDeviceUserClient` & `IOGPUNewResourceReturnData` ABI Delta

Despite successful `AGXMetalA12` loading and device initialization, GPU memory/queue operations fail on the live device:
- `newBufferWithLength:4096`, `newBufferWithBytesNoCopy:`, `newTextureWithDescriptor:`, and `newHeapWithDescriptor:` all return `0x0` (`nil`).
- `newCommandQueue` crashes (`SIGNAL 11`, `si_addr=0x30` at `AGXMetalA12 + 0x1bb44`, `LR = 0x1bacc`), dereferencing `[nil->_res + 0x18]` after `initUntrackedInternalBufferWithDevice:length:options:` returns `nil`.

Cross-referencing `22H390` kernel `com.apple.iokit.IOGPUFamily` against `22H390` DSC `IOGPU.framework` and `24B156` DSC `IOGPU.framework` identified two concrete ABI mismatches:

1. **ExternalMethod selector shift (`-1` for `sel >= 6`):**
   - `22H390` `IOGPUDeviceUserClient` dispatch table (`fo=0xd56b10..0xd57050`) has **56 entries (`0..55`)**, including `sel=6` (`_IOGPUDeviceCreateWithAPIProperty` @ `fo=0x2a8393c`).
   - `24B156` `IOGPU.framework` removed `sel=6`, keeping **55 entries (`0..54`)** for `IOGPUDeviceUserClient`. Selectors `0..5` match (`IOGPUDeviceCreate` succeeds), whereas `22H390` selectors `7..55` shifted down by `-1` to `6..54` in `24B156` (so a `24B156` call with `sel >= 6` hits `22H390` `sel` instead of `sel + 1`):
     - `IOGPUCommandQueueCreate`: `6` (`24B156`) vs `7` (`22H390`)
     - `ioGPUCommandQueueFinalize`: `7` (`24B156`) vs `8` (`22H390`)
     - `IOGPUResourceCreate`: `8` (`24B156`) vs `9` (`22H390`) — calling `sel=8` hits `22H390` `s_delete_command_queue` and fails with `0xe00002c2` (verified live on device: `IOConnectCallMethod(conn, sel=8, ...)` returned `0xe00002c2`, `sel=9` returned `0x0`)
     - `IOGPUDeviceCreateDeviceShmem`: `12` (`24B156`) vs `13` (`22H390`)
     - `IOGPUNotificationQueueCreate`: `14` (`24B156`) vs `15` (`22H390`)
     - `IOGPUCommandQueueSubmitCommandBuffers`: `25` (`24B156`) vs `26` (`22H390`)
     - `IOGPUResourceCreateIOSurface`: `36` (`24B156`) vs `37` (`22H390`)
     - `IOGPUResourceGroupUpdateResources`: `52, 53` (`24B156`) vs `53, 54` (`22H390`)
     - `IOGPUDeviceCreateDeviceAssertion`: `54` (`24B156`) vs `55` (`22H390`)

2. **`IOGPUNewResourceReturnData` output struct growth (`0x50 -> 0x58`):**
   - `IOGPUNewResourceArgs` (input) remains `0x58` bytes in both builds.
   - `24B156` `IOGPUResourceCreate` (`0x2213ba59c`: `add x25, x22, #0x58`) expects an **`0x58`-byte** fixed struct (up from `0x50` in `22H390`), inserting an 8-byte field at `+0x18` (`[res + 0x70]`) and shifting `+0x18..+0x50+` down by `+8`:
     - `flags`: `+0x18 -> +0x20`
     - `resourceID`: `+0x1c -> +0x24`
     - `residentDataSize`: `+0x20 -> +0x28`
     - `+0x28 -> +0x30`
     - `+0x30..+0x47 -> +0x38..+0x4f`
     - `+0x48 -> +0x50`
     - driver `extra`: `+0x50 -> +0x58`

3. **`s_new_command_queue` (`24B156` `sel=6` -> `22H390` `sel=7`) & `s_submit_command_buffers` (`24B156` `sel=25` -> `22H390` `sel=26`):**
   - `24B156` marks `IOGPUDeviceUserClient::s_new_command_queue` `checkStructureInputSize` as variable (`0xFFFFFFFF`, minimum `0x408`), whereas `22H390` locks both entitled `[7]` and restricted `[82]` dispatch entries to `0x408`.
   - `24B156` `_IOGPUCommandQueueSubmitCommandBuffers` passes `scalarOutputCount = 1` and reads `outScalar[0]`, whereas `22H390` `s_submit_command_buffers` (`sel=26`) has `checkScalarOutputCount = 0` in both dispatch tables and would fail `IOUserClient::externalMethod` with `kIOReturnBadArgument`.

4. **Why `DYLD_INTERPOSE` cannot fix this in userland:**
   - `24B156` `IOGPU.framework` branches to `IOKit` `IOConnectCall*` using direct PC-relative `ADRP+ADD+BR` DSC stubs (`0x223d29340 -> 0x1a31fd7cc`), bypassing GOT pointers.
   - Resolved via kernel semantic patcher `KernelHybridIOGPUResolver` (`IOGPUFamily` + `com.apple.kernel` `__TEXT_EXEC` cave shim), detailed in Section 3.2 below.

---

## 3. Kernel Display & GPU Resolvers

### 3.1 `KernelHybridIOMFBResolver` Verification & CLI Registration

- Added [`Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridIOMFBResolverTests.swift`](../../Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridIOMFBResolverTests.swift):
  - Synthetic chained-pointer dispatch (`(1 << 63) | offset`) resolution, 19-word shim opcode verification, entry/return branch encoding, `GuardedPatchApplier` application, and idempotent re-resolution/re-application.
  - Plain VA dispatch + `MH_FILESET` `com.apple.kernel` `__TEXT_EXEC` cave selection (`headSlackWords=256`, `tailReserveWords=128`).
  - Fail-closed negative coverage: missing `"com.apple.private.gain-map-access"` anchor, corrupt `pacibsp`, missing `+0x3f0` check, missing `ADRP` xref, duplicate dispatch entries (`ambiguousCandidate`), pre-rewritten/unexpected dispatch size (`0xFFFFFFFF`), undersized cave (`400 < 403` words), and atomic `GuardedPatchApplier` rejection on dirty cave.
  - Exact `22H390` kernelcache (`kernelcache.release.iPhone11,2_4_6`) resolution (`21` records) and idempotent `GuardedPatchApplier` apply/re-resolve check.
- Registered `"hybrid-iomfb"` (`KernelHybridIOMFBResolver.name`) in [`Sources/Liter8CLI/PatchCommands.swift`](../../Sources/Liter8CLI/PatchCommands.swift) and [`Sources/Liter8CLI/Support.swift`](../../Sources/Liter8CLI/Support.swift). (`KernelPlanResolvers.swift` left unmodified per coordinator instructions.)

### 3.2 `KernelHybridIOGPUResolver` (`kernel-hybrid-iogpu`) Implementation & Verification

- Implemented [`Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOGPUResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOGPUResolver.swift) using pure semantic discovery (no hardcoded runtime offsets):
  - Anchors on the unique C-strings for `s_new_command_queue`, `s_new_resource`, and `s_submit_command_buffers`, resolves both consecutive 56-entry `IOExternalMethodDispatch` tables (entitled `[0..55]` + restricted `[56..111]`) via direct pointer / ARM64 chained-fixup decoding, and checks `[0..5]` parity across both tables.
  - Locates `IOGPUDeviceUserClient::externalMethod` (`cmp w1, #0x37` + `b.hi` to `super::externalMethod`), `IOGPUDevice::new_resource` (sole `BL` callee of `s_new_resource` with `cmp x3, #0x58` + `ldr w9, [x0, ...]` + `add x9, x9, #0x50` + `cmp x9, x8` + `b.hi`), `s_new_resource` epilogue (`mov x23, x2` preserved to `mov x0, x19` + `ldp` + `retab`), and prologue `sub sp, sp, #imm` hooks for `s_new_command_queue` and `s_submit_command_buffers`.
- Emits **`50` `PatchRecord`s** on `22H390`:
  1. `entitled-new-command-queue-size` & `restricted-new-command-queue-size`: `[7].checkStructureInputSize` `0x408 -> 0xFFFFFFFF` in both tables.
  2. `entitled-submit-scalar-out` & `restricted-submit-scalar-out`: `[26].checkScalarOutputCount` `0 -> 1` in both tables.
  3. `new-resource-return-size-floor`: `IOGPUDevice::new_resource` `add x9, x9, #0x50` (`0x91014129`) -> `add x9, x9, #0x58` (`0x91016129`).
  4. `41`-word shim in `com.apple.kernel.__TEXT_EXEC` zero cave at `headSlackWords = 1024`, `tailReserveWords = 1280`:
     - Words `[0..7]`: `externalMethod` selector translation (`sel < 6` kept; `6..54 -> 7..55`; `sel >= 55 -> super::externalMethod`).
     - Words `[8..17]`: `s_new_command_queue` guard (`args->structureInput != NULL && args->structureInputSize >= 0x408`, else `kIOReturnBadArgument` `0xe00002c2` + `retab`).
     - Words `[18..22]`: `s_submit_command_buffers` sets `*args->scalarOutput = 0` when non-NULL before executing displaced prologue.
     - Words `[23..40]`: `s_new_resource` epilogue shifts `out[0x18..outSize-9]` backwards by `+8` into `out[0x20..outSize-1]` and zeroes `out[0x18..0x1f]` when `w19 == 0` (`out != NULL && outSize >= 0x58`).
  5. `4` direct `B` branch hooks redirecting `externalMethod`, `s_new_command_queue`, `s_submit_command_buffers`, and `s_new_resource` epilogue into the shim.
- Added [`Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridIOGPUResolverTests.swift`](../../Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridIOGPUResolverTests.swift) (`4/4` passed in release mode):
  - Synthetic `MH_FILESET` + chained-pointer and plain-VA EL1 tests verifying all 50 record IDs/offsets, shim opcodes, branch targets, `GuardedPatchApplier` atomicity, and idempotent re-resolution/re-application.
  - Fail-closed negative coverage (`10` error/rejection paths: missing fileset slice, missing string anchor, corrupted prologue, missing `0x50` size floor, early `ret`, `x23` clobber, entitled/restricted table divergence, partial pre-patch, insufficient cave `< 2345` words, and dirty cave atomic rejection).
  - Exact `22H390` kernelcache (`kernelcache.release.iPhone11,2_4_6`) test confirming `50` records, idempotency, strict byte-range disjointness from all 5 sibling hybrid resolvers (`KernelHybridSysctlResolver`, `KernelHybridIOMFBResolver`, `KernelHybridAKSPassthroughResolver`, `KernelHybridCoreCaptureResolver`, `KernelHybridHIDEventResolver`), and atomic + idempotent combined `GuardedPatchApplier` application across all 6 hybrid resolvers.
- (`KernelPlanResolvers.swift`, `PatchCommands.swift`, and `Support.swift` were not modified for `hybrid-iogpu` per coordinator instructions.)

---

## 4. Integration Instructions (for Track E / `@deploy-integration` & `@coordinator`)

- **Track E (`scripts/hybrid_rootfs.py`):**
  - `AGXMetalA12` is **not** present on `22H390` `boot_rootfs` (`OS`); it must be extracted and reconstructed from **`22H390` `Cryptex1,SystemOS`** (`<boot_cryptex_os>/System/Library/Caches/com.apple.dyld/`):
    ```python
    from hybrid_macho_fix import audit_tree, fix_macho_segment_layout, reconstruct_dsc_macho
    report = reconstruct_dsc_macho(
        boot_dsc_dir,  # <22H390 Cryptex1,SystemOS>/System/Library/Caches/com.apple.dyld
        "/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12",
        temp_donor_dir / "System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12",
    )
    ```
  - Because `AGXMetalA12` does not originate from `boot_rootfs`, Track E must also register the reconstructed file in `donor_entries` (e.g., via an extra collector or inside `macho_fixer` before `_refresh_staged_donor_entries`) so `hybrid-overlay-manifest.json` and `hybrid-bundle.json` include it, and run `audit_tree(temp_donor_dir)` as a fail-closed gate on staged donor Mach-Os. (Use `fix_macho_segment_layout` only for standalone non-DSC Mach-Os; use `reconstruct_dsc_macho` for DSC slices.)
  - Preserve regular file copies (never symlinks) for `AGXMetalA12.bundle/ds.g11p` and the other 12 bundle resources.
- **`@coordinator`:**
  - Both `KernelHybridIOMFBResolver` (`kernel-hybrid-iomfb`, CLI-registered at `liter8 resolve kernel hybrid-iomfb <kc>`, `5/5` tests passing) and `KernelHybridIOGPUResolver` (`kernel-hybrid-iogpu`, `50` records on `22H390`, `4/4` tests passing, strictly disjoint from all 5 sibling hybrid resolvers) are ready for central wiring in `KernelPlanResolvers.swift`.

---

## 5. Verification Ledger & Unverified Scope

- **Verified (host & exact `22H390` binaries, post-final edit, direct exit codes):**
  - `swift build`: `EXIT=0`.
  - `swift test -c release --filter KernelHybrid`: `EXIT=0`, `58` XCTests executed across all hybrid resolver suites (`0` failures, `0` skipped; includes `KernelHybridIOGPUResolverTests` `4/4` and `KernelHybridIOMFBResolverTests` `5/5`), plus `Liter8CLITests.xctest` `0` executed.
  - `make test`: `EXIT=2` — XCTest `Liter8CoreTests.xctest` executed `391` tests (`320` passed, `70` private-fixture skipped, `1` failure in unrelated `DyldSharedCacheA12VAMaskResolverTests.testReal24B156Subcache01` at line 307 because the mutable `work-d331pap-hybrid27/hybrid-bundle/preboot-stage/.../dyld_shared_cache_arm64e.01` on disk already has the DSC VA-mask patch applied); Swift Testing passed `51` tests (`10` suites) + `4` tests (`1` suite).
  - `zsh Tests/cli_assert.sh .build/debug/liter8`: `EXIT=0`, `202` passed, `0` failed, `2` skipped (no fixture).
  - `python3 -m unittest -v Tests/test_hybrid_macho_fix.py`: `EXIT=0`, `10/10` passed.
  - Phase 1 checks (code unchanged since Phase 1): `.build/debug/liter8 resolve kernel hybrid-iomfb /Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6` (`EXIT=0`, `21` records emitted at `0xd7e8a4`, `0xe48f98..0xe48fe0`, `0x2b79aa0`); `make integration` (`EXIT=2`, passed `host-file-safety-tests.py` `14/14`, `rootfs-cleanup-tests.py` `12/12`, `fw-workflow-integration.sh`, `ipsw-robustness-integration.py` `14/14`, `firmware-container-integration.py` `5/5`, halted at `python-workflow-tests.py` due to missing `usb` / PyUSB in system `python3` — not re-run in Phase 2).
- **Verified (live `24B156`-on-`22H390` `/tmp` probes, cleaned after testing):**
  - `dlopen`/`NSBundle` load, `AGXPrincipalDevice`, `AGXA12Device` initialization against `AGXAccelerator`, `initLimits`/`initFeatureQueries`, `newLibraryWithSource:`, and direct `IOConnectCallMethod` `sel=8` (`0xe00002c2`) vs `sel=9` (`0x0`).
- **Unverified / pending hardware boot:**
  - Live device execution of `KernelHybridIOGPUResolver` (`MTLCreateSystemDefaultDevice()` buffer/texture/heap creation via `s_new_resource`, `newCommandQueue`, `submitCommandBuffers`), `KernelHybridIOMFBResolver` display swap execution during boot, `backboardd` / `SpringBoard` UI rendering, and OpenGL ES (`AppleMetalGLRenderer`, if any daemon invokes it) remain unverified on hardware until `@coordinator` wires the hybrid kernel resolvers into `KernelPlanResolvers.swift`, deploys the reconstructed `AGXMetalA12` + updated kernelcache, and observes a live boot.
