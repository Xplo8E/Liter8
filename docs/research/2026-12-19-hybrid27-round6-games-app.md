# Hybrid27 Round 6 — Apple Games Crash Root Cause (`IOSurfaceShared` `slab_map` Stride `0xb8` vs `0xd0`)

- **Date:** 2026-12-19
- **Track:** `games-app-crash` (Phase 1 research & root-cause design; no shared source files edited)
- **Target:** `iPhone11,6` (`d331pap`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel
- **Active baseline:** Round 5 `1339`-record `boot-hybrid-sep` (`kern.boottime`: `Sat Dec 19 17:35:12 2026`, `uname`: `PATCHED_ARM64_T8020`)
- **Status:** Root cause **proven statically in `22H390` vs `24B156` kernelcaches and reproduced live on hardware**. Fix designed for `KernelHybridIOSurfaceSharedResolver` (`+1` in-place 4-byte record: `76 -> 77`, `boot-hybrid-sep` `1339 -> 1340`). Requires Phase 2 edit, boot kernelcache rebuild, reboot, and interactive hardware re-test (SSHRD rootfs deploy **not** required).

---

## 1. Executive Summary

Both live Apple Games crash reports (`Games-2026-12-19-175548.ips` and `Games-2026-12-19-175554.ips`), as well as `Preferences-2026-12-19-180354.ips` (Settings iCloud avatar picker) and `mediaanalysisd-2026-12-19-182100.ips`, crash with the **exact same `SIGABRT`** in `-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:].cold.4` (line 681):

> `Pixel format bytes per pixel doesn't match IOSurface bytes per pixel (size casting disallowed by this IOSurface)`

**Root cause:** Round 5's `KernelHybridIOSurfaceSharedResolver` grew the kernel `IOSurfaceShared` slab allocator slot size (`alloc_shared_pair`, `fo=0x2cea680` / `vm=0xfffffff009cee680`) from `mov w2, #0xb8` to `mov w2, #0xd0`, **but missed the corresponding userland mapper stride** in `slab_map`'s `IOSurfaceShared` (`root + 0xf8`) caller (`fo=0x2cf4a90` / `vm=0xfffffff009cf8a90`), which still passes **`mov w5, #0xb8`** (`0x52801705`). In `24B156`, both sites use **`0xd0`** (`alloc` `0x2c04e3c`, `map` `0x2c1026c`).

Because `slab_map` computes `user_shared = user_va_base + slot_index * w5`, **every `IOSurface` allocated in slab slot `>= 1` has its userland `IOSurfaceShared` pointer shifted backwards by `slot_index * 0x18` bytes** (or aligned into an earlier slot!). As a result, userland reads garbage/zeros for:

- `allowsPixelSizeCasting` (`shared + 0x2c`) — live-observed `0` even when `kIOSurfacePixelSizeCastingAllowed = @YES`
- `isMemoryRegionUsed` (`shared + 0x30`)
- `bulkAttachments` (`shared + 0x34 .. +0xb7`), including `CleanAperture`, `YCbCrMatrix` (`+0x6e`, live-observed `0` immediately after `IOSurfaceClientSetYCbCrMatrix(c, 7)`), `ColorPrimaries`, `TransferFunction`, `HDR` metadata
- `compressedTileDataRegionMemoryUsed[0..4]` (`shared + 0xb8 .. +0xcb`)

When `VideoToolbox`'s `vtMetalTransferSessionTransferImageCommonSync` wraps a non-planar `2vuy` (`bpe=4`, `ew=2`, `eh=1`, `planes=0`) destination buffer in a size-cast Metal view (`MTLPixelFormatRG32Uint`, 8 bytes/element), `IOGPU` checks `IOSurfaceAllowsPixelSizeCasting(surface)` (`0`), sees `8 != 4`, and aborts.

**Cross-track impact:** This single missed 4-byte instruction also directly explains why Round 5's `KernelHybridIOSurfaceSharedResolver` did **not** resolve Photos green/black thumbnails, `Preferences` avatar picker crashes, `mediaanalysisd` crashes, and potentially Preview / Find My / compositor surfaces reading `IOSurfaceShared` (`thumbnails-iosurface-img`, `ui-compositor-flicker`, `maps-weather-findmy`).

---

## 2. Live Crash Evidence (`24B156` on Round 5 `1339`-Record Boot)

### 2.1 Apple Games Crashes

Both reports hit `EXC_CRASH` / `SIGABRT` on `com.apple.SwiftUI.prepare-image`:

| File | Launch → Capture | Faulting Thread |
| --- | --- | --- |
| `Games-2026-12-19-175548.ips` | `17:55:41.48` → `17:55:47.63` (~6.1s) | Thread 3 (`com.apple.SwiftUI.prepare-image`) |
| `Games-2026-12-19-175554.ips` | `17:55:48.48` → `17:55:52.61` (~4.1s) | Thread 6 (`com.apple.SwiftUI.prepare-image`) |

Identical stack on both crashes:

```text
#00 libsystem_kernel.dylib + 0xb1fc   (__pthread_kill + 8)
#01 libsystem_pthread.dylib + 0x7440  (pthread_kill + 268)
#02 libsystem_c.dylib + 0x7996c       (abort + 148)
#03 libsystem_c.dylib + 0x78de0       (__assert_rtn + 284)
#04 Metal + 0x1e6a40                  (MTLReportFailure.cold.1 + 48)
#05 Metal + 0x1b2c00                  (MTLReportFailure + 836)
#06 IOGPU + 0x2a544                   (-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:].cold.4 + 36)
#07 IOGPU + 0x8454                    (-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:] + 1536)
#08 AGXMetalA12 + 0x40e46c            (<redacted> + 308)
#09 CoreVideo + 0x1d128               (CVMTLTextureCreate + 472)
...
#15 CoreVideo + 0x1a3d4               (CVMetalTextureCacheCreateTextureFromImage + 220)
#16 VideoToolbox + 0x3d9e40           (vtMetalTransferSessionTransferImageCommonSync + 3928)
#17 VideoToolbox + 0x3d8e48           (VTMetalTransferSessionTransferImageSync + 304)
#18 VideoToolbox + 0x4e9b0c           (vtPixelTransferSession_BuildChain + 9884)
#19 VideoToolbox + 0x3abd4            (_VTPixelTransferSessionTransferImage + 1576)
#20 VideoToolbox + 0x9378             (VTPixelTransferSessionTransferImage + 460)
#21 CMPhoto + 0x4118c                 (_convertAndScalePixelBuffer + 1956)
...
#27 CMPhoto + 0x23e84                 (CMPhotoDecompressionContainerCreateImageForIndex + 204)
#28 ImageIO + 0x947f0                 (HEIFReadPlugin::copyIOSurfaceImp(...) + 1024)
...
#34 QuartzCore + 0xed5d8              (CA::Render::copy_image(...) + 2844)
#35 SwiftUICore + 0x370620            (-[_SwiftUIProxyImage prepare] + 56)
```

### 2.2 Other Processes Hitting the Exact Same Stack (Cross-Track)

| Crash File | Top Caller Above `CMPhoto` | Frame `#06`..`#22` |
| --- | --- | --- |
| `Preferences-2026-12-19-180354.ips` | `HEIFReadPlugin::copyImageBlockSetImp` | Identical (`IOGPU + 0x2a544` ← `AGXMetalA12 + 0x40e46c` ← `CVMTLTextureCreate` ← `vtMetalTransferSessionTransferImageCommonSync`) |
| `mediaanalysisd-2026-12-19-182100.ips` | `-[VCPImageManager acceleratedDecodeImageData:...]` | Identical (`IOGPU + 0x2a544` ← `AGXMetalA12 + 0x40e46c` ← `CVMTLTextureCreate` ← `vtMetalTransferSessionTransferImageCommonSync` ← `VTMetalTransferSessionDoTransfer` ← `VTPixelTransferChainDoTransfer`) |

Note: `PosterBoard-2026-12-19-180256.ips` is a separate `MTLReportFailure` inside `MPSImage + 0x29b4` ← `+[CIAreaAverageProcessor processWithInputs:arguments:output:error:]` (tracked outside Games). `Measure-2026-12-19-180522.ips` is a separate `ARKitCore` `ARSISemanticSegmentationTechnique _prepareOnce:` abort.

---

## 3. Binary & Disassembly Evidence

### 3.1 `24B156` `IOGPU` Assertion (`cold.4`, line 681)

In `24B156` `IOGPU` (`__TEXT` vmaddr `0x20d735000`), `-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:]` (`0x20d73ce54`) checks non-planar surfaces (`IOSurfaceGetPlaneCount(surface) == 0`, skipped when planar at `0x20d73cfac`):

```arm64
20d73d094: mov  x0, x20                ; iosurface
20d73d098: bl   0x2100da8c0            ; IOSurfaceAllowsPixelSizeCasting
20d73d09c: cbnz w0, 0x20d73d0b4        ; skip bpp check if casting allowed
20d73d0a0: mov  x0, x20                ; iosurface
20d73d0a4: bl   0x2100da8e0            ; IOSurfaceGetBytesPerElement
20d73d0a8: ldr  x8, [sp, #0x78]        ; MTLGetTextureLevelInfoForDeviceWithOptions bytesPerPixel
20d73d0ac: cmp  x8, x0
20d73d0b0: b.ne 0x20d73d450            ; -> .cold.4 (line 0x2a9 = 681)
```

`.cold.4` (`0x20d75f520`) passes line `0x2a9` (681) and CFString `0x26a657ff8` (`"Pixel format bytes per pixel doesn't match IOSurface bytes per pixel (size casting disallowed by this IOSurface)"`, cstring `0x34639`).

### 3.2 `AGXMetalA12` vs `24B156` `AGXMetalA13` (Ruled Out)

`AGXMetalA12` (`0x40e338`, UUID `75E1C62C-DEC3-319D-B221-85F6DD9014A9`, reconstructed `4,985,568` B) matches `24B156` `AGXMetalA13` (`-[AGXTexture initWithDevice:desc:iosurface:plane:slice:]`, `0x18c507b4c`) identically through the `objc_msgSendSuper2` call to `initWithDevice:descriptor:iosurface:plane:field:args:argsSize:`, including `argsSize = 0x68` (104 bytes) and all register assignments.

### 3.3 `24B156` `IOSurface.framework` Accessors

```arm64
_IOSurfaceClientAllowsPixelSizeCasting (0x1c35054d0):
  ldr  x8, [x0, #0x78]    ; IOSurfaceShared *
  ldrb w0, [x8, #0x2c]    ; identical offset in 22H390 and 24B156 kernels
  ret

_IOSurfaceClientGetBytesPerElement (0x1c3509490):
  ldrh w0, [x0, #0xd0]
  ret
```

Both `22H390` (`0x2cd2478`, `0x2cd3d90`, `0x2ce377c`) and `24B156` (`0x2be92f0`, `0x2bead60`, `0x2bfc8bc`) kernels read `IOSurfacePixelSizeCastingAllowed` into `shared + 0x2c` (bit 16 of surface flags at `[x19, #0x3b8]` in `22H390` / `[x19, #0x3d0]` in `24B156`).

### 3.4 Missed `slab_map` Stride Constant in `22H390` `com.apple.iokit.IOSurface`

Exhaustive scan of `com.apple.iokit.IOSurface.__TEXT_EXEC` (`22H390` `fo 0x2ccd670..<0x2cfb468`, `size 0x2ddf8`) for `MOVZ` / `CMP` with `#0xb8` (184), `#0x59` (89), and all callers of `slab_alloc` (`0x2cea724`) and `slab_map` (`0x2cf4b14`):

| Pool Field | `slab_alloc` Caller (`22H390`) | `slab_map` Caller (`22H390`) | `22H390` Size | `24B156` Size | Round 5 Status |
| --- | --- | --- | --- | --- | --- |
| `root + 0xf8` (`IOSurfaceShared`) | `0x2cea680` (`vm 0xfffffff009cee680`, `mov w2, #0xb8`) | **`0x2cf4a90` (`vm 0xfffffff009cf8a90`, `mov w5, #0xb8`, word `0x52801705`)** | `0xb8` | **`0xd0`** (`alloc 0x2c04e3c`, `map 0x2c1026c`, word `0x52801a05`) | `alloc` patched; **`map` MISSED** |
| `root + 0x100` (pool 2) | `0x2cea6d8` (`mov w2, #0x40`) | `0x2cf4ac0` (`mov w5, #0x40`) | `0x40` | `0x40` (`map 0x2c102d4`) | Unchanged |
| `root + 0x130` (pool 3) | `0x2ce6d38` (`mov w2, #0x8`) | `0x2cf4d00` (`mov w5, #0x8`) | `0x8` | `0x8` | Unchanged |

`slab_map` caller in `22H390` (`0x2cf4a74..0x2cf4a98`):

```arm64
0x2cf4a74: ldr  x8, [x19, #0x20]
0x2cf4a78: ldr  x0, [x8, #0xf8]      ; IOSurfaceShared slab pool
0x2cf4a7c: add  x1, x19, #0x28       ; &slab_map_cache
0x2cf4a80: ldr  x3, [x19, #0x10]       ; task
0x2cf4a84: mov  w23, #0x1001
0x2cf4a88: mov  x2, x21              ; slot_index
0x2cf4a8c: mov  w4, #0x1001
0x2cf4a90: mov  w5, #0xb8            ; <--- MUST BE mov w5, #0xd0 (0x52801a05)
0x2cf4a94: mov  x6, x22              ; out userland IOSurfaceShared*
0x2cf4a98: bl   0x2cf4b14            ; slab_map
```

Inside `slab_map` (`0x2cf4b14`):
- `x20` receives `w5` (`0xb8` → `0xd0`).
- Capacity per slab is read dynamically from `[slab, #0x20]` (`0x2cf4c10: ldr w8, [x24, #0x20]`, populated by `slab_alloc` as `0x4000 / 0xd0 = 78`).
- Userland pointer is computed dynamically as `0x2cf4c54: madd x8, x9, x20, x8` (`user_va_base + slot_index * w5`).

All other `#0xb8` / `#0x59` occurrences in `22H390` `com.apple.iokit.IOSurface` were audited and ruled out:
- `0x2ce5d04`, `0x2ce94dc`, `0x2cedbdc`, `0x2cf3180`: `add x8/x9, x*, #0xb8` for `blraa` vtable dispatch at offset `+0xb8`.
- `0x2cfaea8`: `mov w9, #0x59` (`89`), source line number passed to a logging/assert helper.
- `24B156` `kc24.bin` contains **exactly two** `MOV #0xd0` instructions in `com.apple.iokit.IOSurface` (`0x2c04e3c` alloc, `0x2c1026c` map), matching `22H390`'s two `MOV #0xb8` instructions (`0x2cea680` alloc, `0x2cf4a90` map).

---

## 4. Live Hardware Reproduction & Verification

All probes ran under `/var/tmp` on `iPhone11,6` (Round 5 `1339`-record boot) and were removed afterwards (note: `/bin/rm` absent; see cleanup note below).

1. **Exact crash reproduction via `VTPixelTransferSessionTransferImage` + `IOGPUMetalTexture` ObjC swizzle:**
   - `420f (4032x3024) -> 2vuy (300x225)` (and `420f 1200x900 -> 2vuy 300x225`, `420f -> yuvs`, `xf20 -> 2vuy`) crashed with exit `134` (`SIGABRT`) and the **exact same stack** (`cvmtl_one-2026-12-19-182654.ips`) matching `Games`, `Preferences`, and `mediaanalysisd` (`#00..#17`, `#19..#22`):
     ```text
     [IOGPUTex] desc_pf=540(MTLPixelFormatRGB8_420_2P) 4032x3024 surf='420f' planes=2 bpe=1 ew=1 eh=1 bpr=6052 cast=0 plane=0 field=0 argsSize=104
     [IOGPUTex] desc_pf=103(MTLPixelFormatRG32Uint) 75x225 surf='2vuy' planes=0 bpe=4 ew=2 eh=1 bpr=640 cast=0 plane=0 field=0 argsSize=104
     -[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:]:681: failed assertion `Pixel format bytes per pixel doesn't match IOSurface bytes per pixel (size casting disallowed by this IOSurface)'
     ```
   - By contrast, `420f -> 420f` also wraps the destination in a size-cast texture (`MTLPixelFormatR32Uint`, 4 B/px vs `bpe=1`), yet succeeds only because `planes=2` causes `IOGPU` to bypass the line 681 check (`0x20d73cfac`).

2. **Direct proof of `0xb8` userland stride vs `0xd0` kernel stride:**
   - Allocating 16 consecutive `2vuy` surfaces via `IOSurfaceClientCreate` with `kIOSurfacePixelSizeCastingAllowed = @YES` and calling `IOSurfaceClientSetYCbCrMatrix(c, 7)`:
     ```text
     i= 0 sh=0x6d2401cc0 off=0x1cc0 delta=0x0   allows=0 ycbcr=0 sh[0x2c]=0
     i= 1 sh=0x6d2401ee8 off=0x1ee8 delta=0x228 allows=0 ycbcr=0 sh[0x2c]=0  (3 * 0xb8)
     i= 2 sh=0x6d2401fa0 off=0x1fa0 delta=0xb8  allows=0 ycbcr=0 sh[0x2c]=0
     i= 3 sh=0x6d2402058 off=0x2058 delta=0xb8  allows=0 ycbcr=0 sh[0x2c]=0
     ...
     i=10 sh=0x6d2402618 off=0x2618 delta=0x170 allows=0 ycbcr=0 sh[0x2c]=0  (2 * 0xb8)
     i=11 sh=0x6d24026d0 off=0x26d0 delta=0xb8  allows=0 ycbcr=0 sh[0x2c]=0
     ```
   - Earlier 3-surface dump confirmed the exact `-0x18` byte shift between kernel (`0xd0`) and userland (`0xb8`):
     - `c2` (slot 0, `0x10445c000`, `NO`): `sh2[0x20]=0x01`, `sh2[0x28]=0x1000`, `sh2[0x2e]=0x01`.
     - `c3` (slot 1, `0x10445c0b8`, `DEF`): `delta = +0xb8` (not `+0xd0`), `sh3[0x20..0x37]` all zero (real bytes sit at `+0xd0`, `0x18` bytes ahead).
     - `c1` (`0x104457758`, `YES`, `0x3758 = 77 * 0xb8 = 68 * 0xd0 + 0x18`): `sh1[0x08]=0x03`, `sh1[0x10]=0x1000`, `sh1[0x14]=0x01`, `sh1[0x16]=0x01` — slot 68's header `+0x20, +0x28, +0x2c, +0x2e` shifted by **`-0x18` bytes**! Consequently `IOSurfaceClientAllowsPixelSizeCasting(c1) == 0` and `IOSurfaceClientGetYCbCrMatrix(c1) == 0`.
   - Control check on macOS (`IOSurfaceCreate` with same `2vuy` dict): `allowsPixelSizeCasting == true` both when `pixelSizeCastingAllowed` is `true` and when unset.

3. **Secondary observation (unverified side effect):** In the first `cvmtl_one` batch, `RGhA -> MTLPixelFormatRGBA16Float (115)`, `L008 -> R8Unorm (10)`, and `L016 -> R16Unorm (20)` each returned `-6684` (`kCVReturnPixelBufferNotMetalCompatible`) once, then returned `0` on subsequent runs (`5/5`). Re-check after fixing `slab_map` stride to see if `IOSurfaceShared` misalignment was corrupting flags checked during `CVMTLTextureCreate`.

---

## 5. Proposed Long-Term Fix (Owning Layer)

Fix at the owning kernel resolver — **`Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceSharedResolver.swift`** (zero userland shim, zero hardcoded runtime offsets, pure semantic 4-byte in-place patch):

1. Add `movW5B8: UInt32 = 0x5280_1705` (`mov w5, #0xb8`) and `movW5D0: UInt32 = 0x5280_1A05` (`mov w5, #0xd0`).
2. Add `locateMapperSite(in:layout:textRanges:)` scanning `com.apple.iokit.IOSurface.__TEXT_EXEC` for a **unique** `mov w5, #0xb8/#0xd0` site semantically anchored by:
   - Earlier in the same window/function: `ldr x0, [x8, #0xf8]` (`root + 0xf8` shared pool), `mov w4, #0x1001`, and `bl slab_map` immediately after (`+8` bytes).
   - Verifying `slab_map` contains `ldr w8, [xR, #0x20]` (dynamic slab capacity) and `madd x8, x9, x20, x8` (`user_va_base + slot_index * w5`).
   - Verifying the paired second `slab_map` call in the same function maps pool `root + 0x100` (`ldr x0, [x8, #0x100]`) with `mov w5, #0x40` (matching `alloc_shared_pair`'s `0xb8`/`0x40` pairing).
3. Enforce bijective state consistency: `guard (mapper.currentWord == Self.movW5D0) == isAlreadyApplied` so mixed `alloc=0xd0/map=0xb8` or `alloc=0xb8/map=0xd0` images fail closed.
4. Emit one additional `PatchRecord`:
   - `id`: `"kernel.hybrid-iosurface-shared.map-stride"`
   - `component`: `"kernelcache"`
   - On `22H390`: `fo = 0x2cf4a90` (`vm = 0xfffffff009cf8a90`), `0x5280_1705 -> 0x5280_1A05`.
   - Total records in `KernelHybridIOSurfaceSharedResolver`: **`76 -> 77`**; `boot-hybrid-sep`: **`1339 -> 1340`**. Non-hybrid `boot-sep` remains unchanged (`274`).

### Exact Files to Touch in Phase 2

1. `Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceSharedResolver.swift` — add `locateMapperSite` + mixed-state guard + `map-stride` `PatchRecord`.
2. `Tests/Liter8CoreTests/KernelHybridIOSurfaceSharedResolverTests.swift` — add synthetic `slab_map` fixture + mixed-state (`alloc=0xd0, map=0xb8`), missing/duplicate mapper negative guards + update exact `22H390` record count `76 -> 77`.
3. `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift` — bump expected `boot-hybrid-sep` record count by `+1` (`1339 -> 1340`).

No changes required to `scripts/`, `device/`, `KernelPlanResolvers.swift`, `Support.swift`, or `PatchCommands.swift`.

---

## 6. Verification Plan & Unverified Items

- **Phase 2 static/unit/fixture tests:**
  - `swift test -c release --filter KernelHybridIOSurfaceSharedResolverTests`
  - `make test-fixtures` (or `ReleaseFixtureTests` verifying `boot-hybrid-sep` count + disjointness against all sibling hybrid resolvers, idempotent re-resolve/re-apply, and `kc24.bin` rejection).
- **Hardware verification after rebuild + reboot (currently unverified):**
  1. Re-run `verify_slot_stride` (`16` consecutive `2vuy` surfaces with `kIOSurfacePixelSizeCastingAllowed = @YES` and `SetYCbCrMatrix(7)`): confirm `delta == 0xd0` (or integer multiple of `0xd0`), `allows == 1`, `sh[0x2c] == 1`, and `ycbcr == 7`.
  2. Re-run `VTPixelTransferSessionTransferImage` `420f (4032x3024) -> 2vuy (300x225)`: confirm `st == 0` with no `:681` abort.
  3. Launch Apple Games interactively and verify no crash (and check whether any secondary crash behind this one surfaces, e.g. `gamed`/`GameKit`).
  4. Check `Preferences` (Settings → iCloud avatar picker), `mediaanalysisd`, Photos green/black thumbnails, and Preview.
- **Note on `uiopen`:** `uiopen --bundleid com.apple.games` over SSH did not reproduce a crash during this session (likely locked screen / inactive foreground); interactive launch after reboot is required.
- **Note on `/var/tmp`:** Temporary probe files (`l8_games_probe`, `heif_catch`, `t_*.heic`, `vt_matrix_probe`, `heic_big_probe`, `cvmtl_one`, `log_cvmtc.dylib`, `log_iogpu.dylib`, `mtl_pf_info`, `cast_test`, `cast_dump`, `cast_dump2`, `dump_shared`, `dump_shared2`, `verify_slot_stride`) were attempted to be removed via `rm -f`; `/bin/rm` is absent in minimal SSH shell, so confirm cleanup with `$JB/usr/bin/rm` on real path or next reboot.
