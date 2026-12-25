# Hybrid27 Round 6: Thumbnails, Image Pickers, Preview & `IOSurfaceShared` Mapping-Stride Bug

- **Date:** 2026-12-19
- **Track:** `thumbnails-iosurface-img` (Phase 1 Research & Root-Cause Design)
- **Target:** `iPhone11,6` (`d331pap`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel (`1,339`-record `boot-hybrid-sep`, booted `2026-12-19 17:35:12`)
- **Status:** Primary root cause **proven statically in both `22H390`/`24B156` kernelcaches, verified inside `Ramdisk/Kernelcache.im4p`, and reproduced live on hardware** across all 3 failure classes (green-padded thumbnails, `IOGPUMetalTexture.cold.4` aborts, and `PosterBoard` `MPSImage` `nil`-texture aborts). No shared source files edited in Phase 1.

## 1. Confirmed Root Cause: Round 5 Missed `map_shared_pair` Stride (`0x2cf4a90`: `mov w5, #0xb8`)

Round 5's `KernelHybridIOSurfaceSharedResolver` (`76` records, confirmed present in `work-d331pap-hybrid27/patch-records/boot-kernel.json` and inside decompressed `Ramdisk/Kernelcache.im4p`) patched:
- `alloc_shared_pair` (`fo 0x2cea680`, `vm 0xfffffff009cee680`): `mov w2, #0xb8` (`0x52801702`) -> `mov w2, #0xd0` (`0x52801a02`)
- `73` `bulkAttachments` field-offset sites (`+0x30..+0xa3 -> +0x34..+0xb7`)
- `2` `compressedTileDataRegionMemoryUsed` sites (`+0xa4 -> +0xb8`)

However, **it missed the paired userland mapping stride** in `map_shared_pair` (`fo 0x2cf4a44`):

| Site | `22H390` (`kernelcache.release.iPhone11,2_4_6`) | `24B156` (`kc24.bin`) | `Ramdisk/Kernelcache.im4p` (booted) |
| --- | --- | --- | --- |
| `alloc_shared_pair` (pool `[root + 0xf8]`) | `fo 0x2cea680` (`vm 0xfffffff009cee680`): `mov w2, #0xb8` | `fo 0x2c04e3c` (`vm 0xfffffff009c08e3c`): `mov w2, #0xd0` | `0x52801a02` (`mov w2, #0xd0`, patched) |
| **`map_shared_pair` (pool `[root + 0xf8]`)** | **`fo 0x2cf4a90` (`vm 0xfffffff009cf8a90`): `mov w5, #0xb8`** | **`fo 0x2c1026c` (`vm 0xfffffff009c1426c`): `mov w5, #0xd0`** | **`0x52801705` (`mov w5, #0xb8`, MISSED)** |
| Pool 2 (`[root + 0x100]`) | `fo 0x2cea6d8` / `0x2cf4ac0`: `mov w2/w5, #0x40` | `fo 0x2c04e94` / `0x2c102d4`: `mov w2/w5, #0x40` | unchanged (identical) |
| Pool 3 (`[root + 0x130]`) | `fo 0x2ce6d38` / `0x2cf4d00`: `mov w2/w5, #0x08` | unchanged | unchanged |
| `YCbCrMatrixIndex` (`0x6a -> 0x6e`) | `fo 0x2cd4a30` | `+0x6e` | `0x3901ba08` (`strb w8, [x16, #0x6e]`, patched) |
| `tile-used` (`0xa4 -> 0xb8`) | `fo 0x2cd3b14` | `+0xb8` | `0x9102e208` (`add x8, x16, #0xb8`, patched) |

### Exact Mechanism

In `22H390` `map_shared_pair` (`fo 0x2cf4a44..0x2cf4ac8`):
```asm
0x02cf4a74  ldr  x8, [x19, #0x20]
0x02cf4a78  ldr  x0, [x8, #0xf8]      ; same IOSurfaceShared slab pool as alloc_shared_pair
0x02cf4a7c  add  x1, x19, #0x28       ; userland slab-mapping cache list
0x02cf4a80  ldr  x3, [x19, #0x10]     ; target task
0x02cf4a84  mov  w23, #0x1001
0x02cf4a88  mov  x2, x21              ; global slot index
0x02cf4a8c  mov  w4, #0x1001
0x02cf4a90  mov  w5, #0xb8            ; <-- MISSED (must be #0xd0)
0x02cf4a94  mov  x6, x22              ; &outSharedUserVA
0x02cf4a98  bl   0x2cf4b14            ; map_slot
```
Inside `map_slot` (`fo 0x2cf4b14..0x2cf4c5c`), after walking slabs by `slab->count` (`0x4000 / 0xd0 = 78` slots/16 KiB slab from `slab_alloc` at `0x2cea8dc`):
```asm
0x02cf4c4c  ldr  x8, [x26, #0x10]     ; mapped slab base VA in user task
0x02cf4c50  mov  w9, w25              ; remainder slotIndex within slab
0x02cf4c54  madd x8, x9, x20, x8      ; base + slotIndex * 0xb8  (MUST be * 0xd0!)
0x02cf4c5c  str  x8, [x9]             ; *outSharedUserVA = misaligned pointer
```

Because `alloc_shared_pair` allocates at stride **`0xd0` (208 B)** while `map_shared_pair` returns `slab_base + slotIndex * 0xb8` (stride **184 B**), **every `IOSurface` with `slotIndex >= 1` has its userland `IOSurfaceClient->shared` pointer (`[client + 0x78]`) shifted backward by `-0x18 * slotIndex` (`-24 * slotIndex`) bytes**, reading arbitrary bytes from earlier `IOSurfaceShared` slots (including `header[0x00..0x2f]`, `bulkAttachments[0x34..0xb7]`, and `compressedTileDataRegionMemoryUsed[0xb8..0xcb]`).

### Exhaustive Static Audit of `22H390` `com.apple.iokit.IOSurface`

- `com.apple.iokit.IOSurface.__TEXT_EXEC` (`fo 0x2ccd670`, `sz 0x2ddf8`, `vm 0xfffffff009cd1670`):
  - All `6` `0xb8` immediates checked: `4` unrelated vtable/call offsets (`add xN, xM, #0xb8` at `0x2ce5d04`, `0x2ce94dc`, `0x2cedbdc`, `0x2cf3180`), `1` `alloc_shared_pair` (`0x2cea680`, patched), and `1` `map_shared_pair` (`0x2cf4a90`, **missed**).
  - `24B156` `kc24.bin` contains exactly the same two `0xd0` constants (`0x2c04e3c`, `0x2c1026c`).
  - All `97` `movk xN, #0xa39b, lsl #48` sites checked: all `76` `ldr xN, [xM, #0x178]` have nearby `0xa39b`; the `21` without `ldr #0x178` in the preceding 6 instructions were individually disassembled and are either `[obj, #0x2f0]` (unrelated 5-element array), `pacda` stores, `[x16, #0x0c]` / `[x16, #0x10]` / `[x16, #0x2c]` header accesses (`< 0x30`), or already-patched bulk/tile sites (`0x2cd3b14`, `0x2cd4a30`, `0x2cdc4b8`, `0x2cdc598..0x2cdc600`, `0x2cdeaa8`). Zero missed bulk/tile field shifts.
  - Zeroing check: `24B156` `alloc_shared_pair` (`0x2c04e54..0x2c04e6c`) clears `0x00..0xcf` (`0xd0` B), while `22H390` `alloc_shared_pair` (`0x2cea694..0x2cea6b0`) clears `0x00..0xb7` (`0xb8` B). Safe because `slab_alloc` (`0x2cea928`) already calls `bzero(slot, x20)` for the full `0xd0` bytes before returning the slot.
  - All `7` `0x74` constants (`0x2cd4c04/8`, `0x2cd694c`, `0x2cd92fc`, `0x2cda2a8`, `0x2cdc618`, `0x2cf0fb4`) are `22H390`'s 18-field bulk-attachment payload size, properly zero-extended to `0x84` by `KernelHybridIOSurfaceResolver`.
  - `24B156` `IOSurface.framework` header offsets `[0x00..0x2f]` verified unchanged: `_IOSurfaceClientIsTiled` `+0x14`, `_IOSurfaceClientIsInUse` `+0x18`, `_IOSurfaceClientAllowsPixelSizeCasting` `+0x2c`, `_IOSurfaceClientIsDisplayable` `+0x2d`; shifted fields: `_IOSurfaceClientGetBulkAttachments` `+0x34` (len `0x84`), `_IOSurfaceClientGetYCbCrMatrix` `+0x6e`.
  - `22H390` `strb w8, [x16, #0x2c]` (`0x2cd2478`, `0x2cd3d90`) confirms `IOSurfacePixelSizeCastingAllowed` is at `[shared + 0x2c]` (identical offset to `24B156`).

## 2. Live Hardware Evidence (`1,339`-Record Boot, Port `2241`)

All probes were compiled for `arm64e`, ad-hoc signed with `codesign -s - --force`, executed under `$JB/var/tmp`, and deleted immediately afterward.

1. **Direct stride proof (`r6_ios_probe3`):**
   10 consecutive 64x64 `BGRA` `IOSurface`s produced consecutive `shared` pointers spaced by **exact `0xb8` (`184` B)**:
   `0x93e4040b8, 0x93e404170, 0x93e404228, 0x93e4042e0, 0x93e404398, 0x93e404450, 0x93e404508, 0x93e4045c0, 0x93e404678` (`delta = 0xb8` for all pairs `i=2..9`).
2. **Bulk-attachment & JPEG green-padding proof (`r6_ios_probe`, `r6_ios_probe2`):**
   - `IOSurfaceSetBulkAttachments2(s, inbuf, 0x84)` (`CleanAperture = {1000,1, 750,1, 0,1, 0,1}`, `inbuf[0x3a] = 5`) returned `kr=0x0`, yet `IOSurfaceGetBulkAttachments` returned all `0x00` for `[0x00..0x32]` (`CopyValue("CleanAperture") = nil`, `GetYCbCrMatrix() = 0`), while unrelated adjacent-slot bytes (`0x01 0x0d` at `shared[0x67..0x68]`, `55 55 0d 00 00 00 10 00` at `shared[0x88..0x8f]`) bled through.
   - `CGImageSource` decode of a clean macOS-encoded solid-red `(240,20,20)` `1000x750` JPEG still reproduces exact `(0,135,0)` green padding:
     - `maxPx=0 -> 1000x750 red=713457 grn=35568 r0_gx=976 c0_gy=732 br=(0,135,0)`
     - `maxPx=500 -> 500x375 red=178242 grn=8404 r0_gx=488 c0_gy=367 br=(0,135,0)`
     - `maxPx=256 -> 256x192 red=46563 grn=2152 r0_gx=250 c0_gy=188 br=(0,135,0)`
     - `maxPx=120 -> 120x89 red=7489 grn=3010 r0_gx=118 c0_gy=65 br=(0,135,0)`
   - *(Note: `r6_ios_probe3`'s direct `IOConnectCallStructMethod(conn, 27, ...)` / `sel=5` returned `0xe00002c2` because it opened a second `IOSurfaceRoot` connection that did not own `surfs[0..2]`; `IOSurfaceSetBulkAttachments2` on the owning client returned `0x0`.)*
3. **10% random `nil` Metal textures -> `PosterBoard` crash proof (`r6_ci_probe`, `r6_nil_tex_probe2`):**
   - `r6_ci_probe`: out of 40 consecutive 128x128 `IOSurface`s, `newTextureWithDescriptor:iosurface:plane:` returned `nil` for **4/40 `BGRA`** and **3/40 `RGBA16F`**.
   - `r6_nil_tex_probe2`: out of 60 consecutive 128x128 `BGRA` `IOSurface`s, `nNil=6`, `nTiled=6`, **`nBoth=6` (100% exact correlation)**:
     - `i=5 tex=0x0 isTiled=230 sh[0x14]=230`
     - `i=6,15,16,30,46 tex=0x0 isTiled=1 sh[0x14]=1`
   - `AGXMetalA12` `0x40e3cc..0x40e3d0` calls stub `0x4637b0` -> GOT `0x480180` (`_IOSurfaceIsTiled`, which reads `ldrb w0, [shared + 0x14]`) and immediately returns `nil` if non-zero.
   - `r6_cast_probe`: `IOSurfaceCreate` with `IOSurfacePixelSizeCastingAllowed = @YES` showed `allowCast=0` and `sh[0x28..0x33]=00...` across all 6 slots (`i=0` was already at `0x...7e8`, shifted into an earlier slot!).

## 3. Mapping Every Crash Log & User Symptom

### 3.1 `IOGPUMetalTexture.cold.4` `SIGABRT` (5+ processes)

Crash reports inspected from `/rootfs/var/mobile/Library/Logs/CrashReporter/`:
- `Photos-2026-12-19-173923.ips` (`CMPhoto.jfifhw.workerQueue` -> `CMPhotoScaleAndRotateSessionTransformImage` -> `VTMetalTransferSessionTransferImageSync` -> `CVMetalTextureCacheCreateTextureFromImage` -> `CVMTLTextureCreate` -> `AGXMetalA12+0x40e46c` -> `IOGPU+0x8454` -> `.cold.4`)
- `Preferences-2026-12-19-180344.ips` (`AVTStickerGenerator` -> `CMPhoto` -> `VTMetalTransferSession` -> `IOGPU.cold.4`) — **Settings -> iCloud avatar picker**
- `Preferences-2026-12-19-180354.ips` (`AVTStickerGenerator` -> `ImageIO HEIFReadPlugin::decodeImageImp` -> `CMPhoto` -> `VTMetalTransferSession` -> `IOGPU.cold.4`) — **Settings -> iCloud avatar picker**
- `mediaanalysisd-2026-12-19-181552.ips` (`VCPImageManager.transcodeQueue` -> `CMPhoto` -> `VTMetalTransferSession` -> `IOGPU.cold.4`)
- `videocodecd-2026-12-19-180538.ips` (`vtDecompressionSubDuctDoAsyncPixelTransferAndOutput_f` -> `VTMetalTransferSession` -> `IOGPU.cold.4`)
- *(Also `Games` 2x reported by `proactive-system-audit`.)*

Exact `24B156` `IOGPU` disassembly (`-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:]`, DSC base `0x20d735000`):
- `0x20d73cf9c`: skips check if `IOSurfaceGetPlaneCount(s) > 0` or `kMetalRegistryID` is set.
- `0x20d73d094..0x20d73d0b0`: calls `_IOSurfaceAllowsPixelSizeCasting` (`ldrb w0, [shared + 0x2c]`). If `0`, compares `MTLPixelFormatInfo.bytesPerPixel` (`[sp, #0x78]`) against `_IOSurfaceGetBytesPerElement` (`ldrh w0, [client + 0xd0]`); on mismatch calls `.cold.4` (`0x20d75f520`): `"Pixel format bytes per pixel doesn't match IOSurface bytes per pixel (size casting disallowed by this IOSurface)"`.
- **Correction to `proactive-system-audit` #1:** `argsSize = 0x68` (`AGXMetalA12` `0x40e444: mov w8, #0x68`) is **NOT** the cause of `.cold.4`. `24B156` `IOGPUMetalTexture` (`0x20d73d0d4..0x20d73d184`) only writes `args[0x00..0x57]` (`0x58` B) and forwards `argsSize` untouched to `super`; `argsSize` is never checked before `.cold.4`.
- **Cause:** Misaligned `shared` (`-0x18 * slotIndex`) causes `IOSurfaceAllowsPixelSizeCasting` (`[shared + 0x2c]`) to read `0` instead of the surface's true `1` flag.

### 3.2 `PosterBoard` Crash Loop (7/7 crashes, Wallpaper -> Photos)

All 7 crashes (`180215`, `180218`, `180220`, `180232`, `180234`, `180238`, `180256`) abort in `+[CIAreaAverageProcessor processWithInputs:arguments:output:error:]` (`CoreImage` `0x1a5fb4c60..0x1a5fb4c84`, called by `-[UIImage(PosterUIFoundation) pui_averageColorForRect:]`):
- `180215`, `180232`, `180234`: `MPSImage +0x2978` (`0x24e3cb5fd`) -> `"[%@ apply...] source may not be nil"` (`input.metalTexture == nil`)
- `180218`, `180220`, `180238`, `180256`: `MPSImage +0x29b4` (`0x24e3cb99d`) -> `"[%@ apply...] destination may not be nil"` (`output.metalTexture == nil`)
- **Cause:** `AGXMetalA12` returns `nil` for ~10% of `IOSurface`-backed Metal textures whenever misaligned `shared[0x14]` (`_IOSurfaceIsTiled`) reads non-zero garbage from an earlier slot.

### 3.3 Symptoms Requiring Post-Fix Re-Test (No Speculative Changes)

- **Photos Library (8,858 items) pure black thumbnails:** `3307.ithmb` (`16.5 MB`), `3324.ithmb` (`161.8 MB`), and `4531.ithmb` (`146.8 MB`) are densely populated with valid ASTC blocks (verified at offsets `0, 1M, 2M, 4M, 8M, 12M, 15M`), `5005.JPG` thumbnails exist in `V2/DCIM/100APPLE/`, and `r6_ci_probe` proved `ASTC_4x4_LDR` renders solid red `(255,0,0,255)` cleanly via `CIImage` on `Apple A12 GPU`. `Photos` and `mediaanalysisd` are both directly broken by `0x2cf4a90`. **Unverified** until re-tested after fixing `0x2cf4a90`; if black thumbnails persist, capture live `idevicesyslog` while scrolling Photos Library and check `PLThumbnailManager` ASTC/JPEG `IOSurface` binding.
- **Preview (`Preview.app` / `Xem trước`) not rendering images when tapped:** No crash logs exist for `Preview`, `QuickLook`, or `ImageThumbnailExtension`. `Preview.app` (`ContentInfoViewer.framework`, `PreviewFoundation.framework`) and `ImageThumbnailExtension.appex` are present. Image decoding/rendering goes through `ImageIO`/`CMPhoto`/`VideoToolbox`/`Metal`/`IOSurface` (`0x2cf4a90`). **Unverified** until tapped on the patched boot; if still blank, capture `idevicesyslog` for `Preview`, `QuickLookUIService`, and `ImageThumbnailExtension`.
- **Unrelated older crash noted:** `Photos-2026-12-19-134731.ips` (prior boot) was a `SIGKILL` in `GeoServices`/`MapKit` `_GEOConfigHasValue` (relevant to `maps-weather-fm`).
- **`Preferences-2026-12-19-173754.ips`:** unrelated `0x8BADF00D` watchdog in `SettingsCellularUI -[PSUICarrierSpaceManager capabilities]+260` waiting on `CommCenter` (already tracked by `proactive-system-audit`).

## 4. Proposed Phase 2 Architectural Fix

Add semantic discovery and patching of `map_shared_pair`'s `mov w5, #0xb8 -> mov w5, #0xd0` directly inside `KernelHybridIOSurfaceSharedResolver` (`+1` in-place 4-byte record: `76 -> 77`, `boot-hybrid-sep`: `1339 -> 1340`).

Semantic matcher design (no hardcoded offsets, strictly mirrors `verifyAllocatorSite` + `verifySlabAllocZerosFullSlot`):
1. Scan `com.apple.iokit.IOSurface.__TEXT_EXEC` for `mov w5, #0xb8` (`0x5280_1705`) or `mov w5, #0xd0` (`0x5280_1A05`).
2. Require `bl map_slot` within `+4..+12` bytes pointing inside `IOSurface.__TEXT_EXEC`.
3. Require the paired preceding pool load (`ldr x0, [x8, #0xf8]`, `add x1, x19, #0x28`, `mov w4, #0x1001`) within `-32..-4` bytes and the paired second pool call (`ldr x0, [x8, #0x100]`, `add x1, x19, #0x30`, `mov w5, #0x40`, `bl map_slot`) within `+0x80` bytes.
4. Verify `map_slot` contains `mov w9, w25` (`0x2A19_03E9`), `madd x8, x9, x20, x8` (`0x9B14_2128`), and `str x8, [x9]` (`0xF900_0128`) (confirming `x20 = w5` directly multiplies the slab remainder slot index).
5. Require **unique match (`count == 1`)** and **consistent state** between `alloc_shared_pair` (`0xb8`/`0xd0`) and `map_shared_pair` (`0xb8`/`0xd0`) — fail closed on any mixed `0xd0`/`0xb8` state (so the exact Round 5 bug can never happen again!).
6. Emit `PatchRecord` id `"kernel.hybrid-iosurface-shared.map-slot-size"` (`0x5280_1705 -> 0x5280_1A05`).

### Exact Files to Touch in Phase 2
1. `Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceSharedResolver.swift` (add `locateMapSlotSizeSite` + `verifyMapSlotSite` + `verifyMapSlotMultipliesIndex` + mixed-state guard + `map-slot-size` `PatchRecord`).
2. `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridIOSurfaceSharedResolverTests.swift` (extend synthetic image with `map_shared_pair` + `map_slot`, add negative guards for missing/duplicate `map_shared_pair`, tampered `madd`, and mixed `0xd0`/`0xb8` alloc-vs-map state; bump exact `22H390` count `76 -> 77` and verify `0` overlap).
3. `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift` (bump `boot-hybrid-sep` expected record count `1339 -> 1340` at lines 607 and 630, and add `"kernel.hybrid-iosurface-shared.map-slot-size"` assertion beside `"kernel.hybrid-iosurface-shared.alloc-size"` at line 622).

*No rootfs deploy, no `l8hybrid27.dylib` change, no `AGXMetalA12` change, no `IOGPU` change needed — boot kernelcache rebuild + reboot only.*

## 5. Cross-Track Dependencies

- **`proactive-system-audit`:** Unifies item #1 (`IOGPUMetalTexture.cold.4` — NOT `argsSize=0x68`!), item #3 (`PosterBoard` 7x `MPSImage` `nil` texture), and likely item #8 (`iconservicesagent` transparent image) and item #11 (`WidgetRenderer_Default`).
- **`maps-weather-fm`:** `Weather` and `MapKit.SnapshotService` `VectorKit::MetalResourceManager::newTexture` failures should be re-tested immediately after this fix (same `isTiled` / `allowCast` / `nil`-texture mechanism).
- **`ui-compositor-flicker`:** `IOSurfaceClientIsDisplayable` (`+0x2d`), `IOSurfaceClientIsInUse` (`+0x18`), `bulkAttachments`, and 10% `nil` Metal textures directly affect `QuartzCore`/`backboardd`/`SpringBoard` composition — re-test Recents flicker and glitches after reboot.
- **`camera-isp-video` & `screen-recording-av`:** `videocodecd-180538` shares the same `IOGPUMetalTexture.cold.4` root cause.
- **`games-app-crash`:** `Games` (2x) shares the same `IOGPUMetalTexture.cold.4` root cause.

## 6. Post-Reboot Discriminating Verification Plan

1. Re-run `r6_ios_probe3` (`sh[i+1] - sh[i]`): must be exact **`0xd0` (`208` B)** for all consecutive slots on the same slab.
2. Re-run `r6_ios_probe2`: `SetBulkAttachments2(0x84)` -> `GetBulkAttachments` returns `{1000,1, 750,1, 0,1, 0,1}` at `0x00..0x1f`, `CopyValue("CleanAperture")` non-nil and exact, `IOSurfaceSetYCbCrMatrix(7)` (or `sel[5]` on owning client) reads back `7` at `shared[0x6e]`.
3. Re-run `r6_ios_probe`: `JPEG maxPx=0/500/256/120` all report **`grn=0`**.
4. Re-run `r6_cast_probe`: `allowCast=1` for all surfaces created with `IOSurfacePixelSizeCastingAllowed = @YES`.
5. Re-run `r6_nil_tex_probe2` (60+ `IOSurface`s): **`nNil=0, nTiled=0`**.
6. Visually verify on device: Photos Albums thumbnails, Discord picker, TikTok avatar, Photos Library (8,858 items), Wallpaper -> Photos (`PosterBoard`), Settings -> iCloud avatar picker (`Preferences`), `Preview` tapping an image, `Games`, and `Weather` map.
