# Hybrid iOS 27 Round 6: Weather Map Crash, SnapshotService Abort & Find My Black Map

- **Date:** 2026-12-19
- **Track:** `maps-weather-fm`
- **Target:** `iPhone11,6` (`d331pap`, A12), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel/SEP (`1,339`-record `boot-hybrid-sep`, booted `2026-12-19 17:35:12`)
- **Status:** Phase 1 complete (research & design only; zero shared source files modified; all device probes unlinked and verified clean; no device identifiers, coordinates, tickets, or credentials recorded)

---

## Executive Summary

| Symptom | Evidence Level | Root Cause | Fix Owner |
| --- | --- | --- | --- |
| **Weather app crashes opening the map** (`Weather-175427.ips`, `175430.ips`) | **Confirmed statically + reproduced live on hardware (`5/40 = 12.5%` `nil` textures, `5/5` tied to `IOSurfaceIsTiled != 0`)** | Round 5 `KernelHybridIOSurfaceSharedResolver` updated `alloc_shared_pair` (`0x2cea680`: `0xb8 -> 0xd0`) but **missed `map_shared_pair` (`0x2cf4a90`: `0x52801705`, `mov w5, #0xb8`)**. Every `IOSurface` in `slotIndex >= 1` maps `IOSurfaceClient->shared` skewed by `-0x18 * slotIndex` bytes. When `shared + 0x14` (`isTiled`) reads non-zero, `AGXMetalA12` returns `nil` from `newTextureWithDescriptor:iosurface:plane:`, and `VectorKit` aborts with `"VectorKit received null texture from Metal"`. | `#30`/`#32` (`KernelHybridIOSurfaceSharedResolver`, `+1` 4-byte record: `0x52801705 -> 0x52801a05`) |
| **`com.apple.MapKit.SnapshotService` crashes identically** (`174743.ips`, `180003.ips`) | **Confirmed statically** (same abort PC `VectorKit +0x2d9590`, same reason string) | `-[GGLImageCanvas createRenderTarget]` allocates a `1087x513` `ggl::IOSurfaceTexture`, hitting the exact same `map_shared_pair` -> `IOSurfaceIsTiled != 0` -> `AGXMetalA12` `nil` -> `VectorKit` abort path. | Same `#30`/`#32` fix |
| **Apple Maps does not crash** | **Confirmed statically** (no `17:35`-boot crash reports; prior-boot `Maps-141036.ips` was a `GeoServices` XPC watchdog) | Apple Maps renders its live map into `MDDisplayLayer` (`CAMetalLayer` drawables) rather than Weather's `md::OverlaysLogic::checkoutSurfaceTexture` (`512x512` `ggl::IOSurfaceTexture`) or `SnapshotService`'s `GGLImageCanvas::createRenderTarget` (`1087x513` `ggl::IOSurfaceTexture`). | None (no crash on `17:35` boot) |
| **Find My renders pins & UI sheet, pure black map background** | **Unverified live (blocked by device lock: `FBSOpenApplicationErrorDomain Code=7 ("Locked")`)**; static/device prerequisites verified | `FindMy` uses standard `MKMapView` (`CustomMapStyle = "explore"`, `VectorKit` `MDDisplayLayer` + `FMMapSnapshotter`), with `geod` tiles present on disk and `VectorKit/default.metallib` loading cleanly (`340` functions). Directly exposed to both `#30`/`#32` (`map_shared_pair` skew: `isTiled`, `bulkAttachments`, `SnapshotService`) and `#29` (missing `IOSurface` `trap[10..12]` / `sel[57..59]` dropping `QuartzCore` Metal `IOSurfaceSharedEvent` fences). | Re-test unlocked after `#30`/`#32` + `#29` land; do **not** patch `FindMy`/`VectorKit` speculatively |
| **`com.apple.gpsd` restart loop** (cross-track) | **Observed live** (`launchctl print system/com.apple.gpsd`: `runs = 16`, `last exit code = 255`) | Unchanged from Round 5 (`docs/research/2026-12-19-hybrid27-round5-location-weather.md` §4) and `#25` item 6. Separate from the map rendering failures. | Follow-up after `#30`/`#32` + `#29` |

---

## 1. Live Crash Report Evidence (`17:35` Boot)

Pulled via `idevicecrashreport -k` (`542` total `.ips` files; `34` dated `>= 17:30` on `2026-12-19`).

### 1.1 Exact Weather & `SnapshotService` Crashes

All four map-related crashes on the `17:35` boot hit the **exact same instruction and abort reason**:

| Crash Report | Queue | `x28` (`textureType`) | `x27` (`width`) | `x26` (`height`) | `x25` (`i`) | `x4 - VectorKit.base` |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `Weather-2026-12-19-175427.ips` | `com.apple.mapdisplay.dispatch.overlaylayoutqueue` | `2` (`2D`) | `512` | `512` | `0` | `0x136ea65` |
| `Weather-2026-12-19-175430.ips` | `com.apple.mapdisplay.dispatch.overlaylayoutqueue` | `2` (`2D`) | `512` | `512` | `0` | `0x136ea65` |
| `com.apple.MapKit.SnapshotService-2026-12-19-174743.ips` | `com.apple.MapKit.SnapshotService.homeQueue` | `2` (`2D`) | `1087` | `513` | `0` | `0x136ea65` |
| `com.apple.MapKit.SnapshotService-2026-12-19-180003.ips` | `com.apple.MapKit.SnapshotService.homeQueue` | `2` (`2D`) | `1087` | `513` | `0` | `0x136ea65` |

- `Weather` stack:
  ```text
  libsystem_kernel.dylib  +0x12f44   __abort_with_payload
  libsystem_kernel.dylib  +0x3571c   abort_with_payload_wrapper_internal
  libsystem_kernel.dylib  +0x356b4   abort_with_reason(2, 6, "VectorKit received null texture from Metal", 2)
  VectorKit               +0x2d9590  ggl::MetalResourceManager::newTexture(ggl::Texture const*)
  VectorKit               +0x2ee97c  ggl::MetalResourceManager::upload(ggl::Texture2DLoadItem const&, ...)
  VectorKit               +0x2d42fc  ggl::MetalResourceAccessor::load(ggl::Texture2DLoadItem&)
  VectorKit               +0xc5f968  md::OverlaysLogic::checkoutSurfaceTexture(unsigned int, unsigned char, unsigned short)::$_0
  ```
- `com.apple.MapKit.SnapshotService` stack:
  ```text
  libsystem_kernel.dylib  +0x356b4   abort_with_reason(2, 6, "VectorKit received null texture from Metal", 2)
  VectorKit               +0x2d9590  ggl::MetalResourceManager::newTexture(ggl::Texture const*)
  VectorKit               +0x1546c   ggl::MetalResourceManager::prepareTexture(ggl::Texture const*, unsigned long long)
  ...
  VectorKit               +0xd52ea8  -[VKImageCanvas renderSceneWithEngine:completion:]
  VectorKit               +0xd4d164  -[VKMapSnapshotCreator renderNextSnapshot]
  ```
- Note on crash registers: `x23=6` and `x24=2` reflect `abort_with_reason`'s own `reason_code`/`reason_flags`, whereas `x25..x28` remain preserved from `ggl::MetalResourceManager::newTexture`.
- Loaded GPU plugin in all four crashes: reconstructed `22H390` `AGXMetalA12` (`4,985,568` B on disk, `4,685,824` B VM size, UUID `75e1c62c-dec3-319d-b221-85f6dd9014a9`). `Weather` also loads `libMetalMetricsInterpose.dylib`, whereas `SnapshotService` does not (ruling it out as the cause).
- Prior-boot reports ruled out as superseded/unrelated:
  - `Weather-2026-12-19-134329.ips` / `134330.ips`: Round 4/5 `os_channel_init_ring` `SIGTRAP` (`0` new occurrences on `17:35` boot).
  - `Maps-2026-12-19-141036.ips`: `0x8BADF00D` `scene-create` watchdog in `GeoServices` `XPCSession.sendSync` (`0` occurrences on `17:35` boot).
  - `Measure-2026-12-19-180522.ips`: unrelated `ARKitCore -[ARSISemanticSegmentationTechnique _prepareOnce:]` abort.

---

## 2. Binary & Disassembly Evidence

### 2.1 `24B156` `VectorKit` (UUID `8B79FBEB-F042-34A1-96EC-5CD590DCB551`)

- `VectorKit + 0x136ea65` (`fo 0x136ea65`): literal C-string `"VectorKit received null texture from Metal"`.
- `ggl::MetalResourceManager::newTexture` (`0x1b6bbefd0..0x1b6bbf590`):
  - `0x1b6bbf328..0x1b6bbf350`: maps bindable index via usage table at `0x1b7b92a80`: `(1, 4, 5, 7, 16390)` (`16390 = 0x4006`).
  - `0x1b6bbf39c..0x1b6bbf3c8`: if `[x20, #0x38] == 4`, calls `-[MTLDevice newTextureWithDescriptor:iosurface:plane:]` (`0x1b8036f40`) with `iosurface = [x20, #0xa0]`, `plane = 0`; otherwise calls `-[MTLDevice newTextureWithDescriptor:]` (`0x1b8036f30`).
  - `0x1b6bbf3d0`: `cbz x24, loc_1b6bbf538` -> logs `"Metal returned null texture."` and calls `abort_with_reason(2, 6, "VectorKit received null texture from Metal", 2)` (`0x1b6bbf58c`, return PC `0x1b6bbf590 = +0x2d9590`).
- `ggl::getPixelFormat(ggl::PixelFormat, bool)` (`0x1b6bbfa90`): maps `13 (0xd)` -> `MTLPixelFormatRGBA8Unorm_sRGB (71)`, `12 (0xc)` -> `RGBA8Unorm (70)`, `42/43` -> `500`, `44/45` -> `520`, ASTC `28..41` / `46..59` -> `204..218` / `186..200` when `w1 != 0`.
- All three `ggl::IOSurfaceTexture::IOSurfaceTexture` callers in `VectorKit`:
  1. `0x1b7542cb8` (`md::OverlaysLogic::runBeforeLayout`): `w = h = x22` (`512` in Weather), `ggl_fmt = 13` (`RGBA8Unorm_sRGB`), `bindable = 3` (`usage = 5`).
  2. `0x1b762a560` (`-[GGLImageCanvas flipImage]`): `bindable = 2` (`usage = 4`).
  3. `0x1b762a878` (`-[GGLImageCanvas createRenderTarget]`): `bindable = 2` (`usage = 4`, producing `1087x513` in `SnapshotService`).
- `ggl::IOSurfaceTexture::IOSurfaceTexture` (`0x1b7a6e33c..0x1b7a6e604`):
  - Computes `bpr = align16(w) * 4`, `alloc = bpr * align16(h)`.
  - Builds an 8-entry `NSDictionary` via `initWithObjectsAndKeys:` (`0x1b7a6e52c..0x1b7a6e5cc`):
    - `kIOSurfaceWidth = @(w)`
    - `kIOSurfaceHeight = @(h)`
    - `kIOSurfacePixelFormat = @('RGBA')` (for `ggl_fmt` `12/13`; `'420f'`/`'420v'` for `42/43`; `'BGRA'` default)
    - `kIOSurfaceBytesPerElement = @4`
    - `kIOSurfaceNonPurgeable = kCFBooleanTrue` (`0x1e00ea328`)
    - `kIOSurfaceBytesPerRow = @(bpr)`
    - `kIOSurfaceAllocSize = @(alloc)`
    - `kIOSurfaceCacheMode = @0`
  - Stores the `IOSurfaceRef` at `[x19, #0xa0]` and sets `[x19, #0x38] = 4` (`0x1b7a6e5f8..0x1b7a6e600`).
- Apple Maps path contrast: `-[MDDisplayLayer _prepareTexture:isDrawable:]` (`0x1b6ef0ae8`) wraps `CAMetalLayer` drawables directly rather than Weather's `md::OverlaysLogic::checkoutSurfaceTexture` or `SnapshotService`'s `GGLImageCanvas::createRenderTarget`.

### 2.2 `22H390` `AGXMetalA12` & `com.apple.iokit.IOSurface`

- In `22H390` `donor-overlay/.../AGXMetalA12`:
  - `-[AGXTexture initWithDevice:desc:iosurface:plane:slice:]` (`0x40e338..0x40e3d0`):
    - `0x40e37c..0x40e388`: calls `_IOSurfaceGetCompressionTypeOfPlane` (`0x4637a0` -> `__auth_got 0x480148`); returns `nil` if `type == 1 || type == 4`.
    - `0x40e3c8..0x40e3d0`: calls `_IOSurfaceIsTiled` (`0x4637b0` -> `__auth_got 0x480180`); **returns `nil` immediately if non-zero**.
  - `-[AGXA12FamilyTexture initImplWithDevice:...]` (`0x3f466c..0x3f51f0`) reads `MTLTextureDescriptorPrivate` directly (`priv+0x00..+0xd0`). Live dump of `24B156` `MTLTextureDescriptorInternal` (`instanceSize = 0xe8`) confirmed `priv+0x00..+0x98`, `priv+0xa8` (`colorSpaceConversionMatrix`), and `priv+0xd0` (`storageMode`) are in bounds and match the accessed offsets (`22H390` `Metal.framework` was not extracted for a full byte-for-byte diff of `priv+0xb0..+0xd0`).
- In `22H390` `kernelcache.release.iPhone11,2_4_6` vs `24B156` `kc24.bin` and booted `work-d331pap-hybrid27/patch-records/boot-kernel.json` (`1,339` records):
  - `alloc_shared_pair` (`22H390` `fo 0x2cea680`: stock `0x52801702` `mov w2, #0xb8`; `24B156` `fo 0x2c04e3c`: `0x52801a02` `mov w2, #0xd0`) **is patched** by `kernel.hybrid-iosurface-shared.alloc-size`.
  - **`map_shared_pair` (`22H390` `fo 0x2cf4a90`: stock `0x52801705` `mov w5, #0xb8`; `24B156` `fo 0x2c1026c`: `0x52801a05` `mov w5, #0xd0`) is NOT patched** in `boot-kernel.json`.
- Also checked and ruled out: `IOGPU` `-[IOGPUMetalTexture initWithDevice:descriptor:iosurface:plane:field:args:argsSize:]` (`0x20d73ce54`) only zeroes `args[0x00..0x57]`, so `AGXMetalA12`'s `argsSize = 0x68` (`0x40e444`) is **not** the cause of `.cold.4` or `VectorKit`'s `nil` texture (aligning with `#30` and `#32`; note `.cold.4` at `0x20d73d094..0x20d73d0b0` checks `_IOSurfaceAllowsPixelSizeCasting`, also corrupted by `map_shared_pair` skew).

---

## 3. Live Device Probe Results & Reproduction

All temporary binaries compiled with `xcrun -sdk iphoneos clang -arch arm64e -mios-version-min=18.0`, ad-hoc signed with `codesign -s - -f`, run over dedicated SSH port `2246`, and cleaned up (`u1=0 u2=0 u3=0` / self-unlinked; zero `vk_*` files remaining in `/var/tmp/`).

| Probe | What It Tested | Result |
| --- | --- | --- |
| `vk_mtl_probe` | Plain `512x512` & `1087x513` textures across `25` pixel formats (`10..260`, `500`, `520`), `sm={0,2}`, `usage={0,1,4,5,7,0x4006}` | **All non-YCbCr passed.** Only plain (non-IOSurface) `500`/`520` returned `nil` (expected). |
| `vk_mtl_probe2` | Added `sampleCount={1,2,4}` (non-float32), `mipmapLevelCount=10/11`, `memoryless (sm=3)`, `2DArray`, `Cube`, and `IOSurface` formats | **All passed** (`supportsTextureSampleCount:4 = 1`). |
| `vk_mtl_probe3` | `CVPixelBuffer` (`420f`, `420v`, `BGRA`) with `mfmt=500`, `R8` (p0), `RG8` (p1), `BGRA` | **All passed** (`RGBA` `CVPixelBufferCreate` returned `-6680`). |
| `vk_mtl_probe4` | Exact FourCC (`'RGBA'`, `'BGRA'`, `'L008'`), `bpr=align16(w)*4`, `ASTC 186..218` | **All passed** (1–2 surfaces, `slotIndex == 0` -> zero skew). |
| `vk_iosurf_exact` | Exact 8-key `ggl::IOSurfaceTexture` dictionary (`kIOSurfaceNonPurgeable=@YES`, `kIOSurfaceCacheMode=@0`) at `512x512` and `1087x513`, `u={4,5,7,0x4006}`, `cm={0,1,2}`, `sm={0,2}` | **All passed** (low slot index). |
| `vk_uid_check` | Exact 8-key `512x512` & `1087x513` + `64` plain textures + `newCommandQueue` as `uid=501` (`mobile`) | **All passed** (`plain_64_fails=0`, `cmdQueue` non-nil). |
| `vk_iosurf_stress` | Render-pass clear to `512x512 RGBA8_sRGB` `IOSurface` + CPU readback + `VectorKit.framework/default.metallib` load | **Passed** (`cb status=4 err=none`, `pixel(0,0)=255,0,0,255`, `vkLib funcCount=340 err=none`). |
| **`vk_slot_skew_probe`** | **`40` consecutive `VectorKit`-exact `512x512 RGBA8_sRGB` `IOSurfaceTexture`s** (`'RGBA'`, `mfmt=71`, `usage=5`, `sm=0`, 8 keys), printing `IOSurfaceIsTiled` & `IOSurfaceGetCompressionTypeOfPlane` | **Reproduced live: `5/40` (`12.5%`) `nil` textures, `5/5` (`100%`) matched `tiled != 0` (`compType=0`)**: `i=05 tiled=230`, `i=06 tiled=1`, `i=14 tiled=1`, `i=15 tiled=1`, `i=29 tiled=1`. |

---

## 4. Find My Pure Black Map Investigation

### Verified Facts
- `FindMy.app/FindMy` (`9,591,312` B) links `MapKit`, `VectorKit`, and `GeoServices`, with `0` direct references to `CAMetalLayer` or `MTLDevice`. It renders the live map using standard `MKMapView` (`FMMapViewController`, `com.apple.findmy.plist`: `CustomMapStyle = "explore"`, `CustomMapMode_Options_explore = {"showsTraffic":false,"showsLabels":true}`), and uses `FMMapSnapshotter` (`MKMapSnapshotter`, `6` refs) for snapshot cards.
- `geod` tile caches are actively populated on the `17:35` boot:
  - `/var/mobile/Library/Caches/GeoServices/ActiveTileGroup.pbd` (`182,570` B, `17:36`)
  - `/var/mobile/Library/Caches/GeoServices/ResourceManifest.pbd` (`335,748` B, `18:08`)
  - `/var/mobile/Library/Caches/com.apple.geod/MapTiles/ExternalData/` (`130,560` B at `17:56`, `313,344` B at `18:07`)
- `VectorKit.framework/default.metallib` loads cleanly (`340` functions, `err=none`).
- Pins (`MKAnnotationView`) and UI sheets are UIKit/CoreAnimation views; the map surface underneath is `VectorKit`'s `MDDisplayLayer` (`CAMetalLayer`), which directly depends on:
  1. `#30`/`#32` (`map_shared_pair` `0x2cf4a90: 0xb8 -> 0xd0`) — `IOSurfaceShared` skew corrupts `isTiled` (causing `nil` textures / `SnapshotService` crashes) and `bulkAttachments` (color primaries/transfer/gamma).
  2. `#29` (`com.apple.iokit.IOSurface` missing `trap[10..12]` / `sel[57..59]`) — drops `QuartzCore` Metal `IOSurfaceSharedEvent` completion fences (`CA::OGL::MetalContext::discover_shared_event` has no fallback when `sel[58]` fails).

### Unverified (Blocked by Device Lock)
- Live foregrounding of `FindMy` via `uiopen --bundleid com.apple.findmy` was denied by `SBMainWorkspace` (`FBSOpenApplicationServiceErrorDomain Code=1`, underlying `FBSOpenApplicationErrorDomain Code=7 ("Locked")`) on both captures (`18:26:10`, `18:34:53`).
- Therefore, whether `#30`/`#32` + `#29` completely resolve `FindMy`'s pure black map or leave a secondary `VectorKit`/`MKMapView`/`PSO` defect is **unverified until unlocked re-test**.

---

## 5. Proposed Architectural Fix & Phase 2 Files

No separate `maps-weather-fm` kernel or userland patch should be added speculatively before `#30`/`#32` and `#29` land:

1. **Fix `Weather` and `SnapshotService` crashes (root cause proven):** wire the `#30`/`#32` semantic fix in `KernelHybridIOSurfaceSharedResolver` (`map_shared_pair`: `0x2cf4a90`, `0x52801705 -> 0x52801a05`, mixed-state fail-closed guard against `alloc_shared_pair`):
   - `Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceSharedResolver.swift`
   - `Tests/Liter8CoreTests/KernelHybridIOSurfaceSharedResolverTests.swift`
   - `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift`
2. **Restore `CAMetalLayer` fence sync for `FindMy` / `Maps` / `SpringBoard`:** `#29` `KernelHybridIOSurfaceTransactionResolver` (`trap[10..12]` / `sel[57..59]`):
   - `Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolver.swift`
   - `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridIOSurfaceTransactionResolverTests.swift`
   - Shared wiring (`KernelPlanResolvers.swift`, `Support.swift`, `PatchCommands.swift`, `ReleaseFixtureTests.swift`)

### Discriminating Post-Fix Hardware Tests (After Rebuild + Reboot + Unlock)
1. Re-run `vk_slot_skew_probe` (`40` consecutive `512x512 RGBA8_sRGB` `IOSurfaceTexture`s): expect `nil=0 tiled=0`.
2. Open **Weather** -> open precipitation/temperature map: verify no `Weather-*.ips` or `com.apple.MapKit.SnapshotService-*.ips` crashes.
3. Open **Find My** (unlocked) while capturing `idevicesyslog`: verify map tiles render instead of black; if still black, capture `FindMy` / `VectorKit` / `PSO error` / `AGX` / `command buffer error` lines (and check `com.apple.gpsd` `exit 255` separately if location blue dot is missing).
4. Smoke-test **Apple Maps** interactive pan/zoom/satellite switch.
