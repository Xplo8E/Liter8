# Hybrid27 Round 7: Photos Library Grid & Wallpaper Photo Picker Pure-Black Thumbnails

- **Date:** 2026-12-19
- **Track:** `photos-thumbs-fix` (Phase 1 Read-Only Research)
- **Target:** `iPhone11,6` (`d331pap`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel (`2,051`-record `boot-hybrid-sep` + `normal-hybrid-sep`, `AGXMetalA12` donor SHA-256 `803d032e8e379fc96e8c5906986080449617299c73ba1205c96813a3286ceaab`)
- **Status:** **Offline/isolated pipeline 100% healthy; exact root cause NOT reproducible while device is locked (`FBSOpenApplicationErrorDomain Code=7`).** Cross-track convergence with `@weather-metal-r7` (#45) strongly isolates the shared boundary to **on-screen `UIKit` + `CAMetalLayer` -> `RenderServer`/`backboardd`** (or an unexercised in-app `PXGMetalRenderer`/`QuartzCore` path), **not** `.ithmb` corruption, `IOSurface`, `PLPositionalASTCImageTable`, `AGXMetalA12` texture/draw primitives, or `Tungsten` atlas/PSO creation. Zero repository source files modified.

## 1. Systematically Disproven Hypotheses (Live `d331pap`, Port `2254`)

All probes were compiled for `arm64e`, ad-hoc signed with `codesign -s - --force`, executed under `$JB/var/tmp`, and removed immediately afterward (confirmed empty on exit).

### 1.1 On-Disk Thumbnail Stores & `Photos.sqlite` Are Valid and Non-Black
- `/rootfs/var/mobile/Media/PhotoData/Thumbnails/` (updated `2026-12-19 22:14` on current boot):
  - `3307.ithmb` (`16,566,528` B, `Square40_ASTC` `40x40`, `entryLength=1628`, 10,176 slots)
  - `3324.ithmb` (`161,798,400` B, `Square124_ASTC` `124x124`, `entryLength=15900`, 10,176 slots)
  - `4531.ithmb` (`146,819,328` B, `AspectLong120_ASTC` `120x120`, `entryLength=14428`, 10,176 slots)
  - `thumbnailConfiguration`: lists `5005, 4531, 3324, 3307`, version `31`.
  - `MISC/PreviewWellImage.jpg` -> `.../IMG_0014.PNG/5005.JPG`.
- `Photos.sqlite`: `10,129` `ZASSET` rows, `0` with `ZTHUMBNAILINDEX < 0` or `NULL`.
- macOS decodes: `img0013_5005.jpg` (`360x780 avg=(39,45,58)`), KTX `3307_0` (`40x40 avg=(71,51,54)`), `3324_0` (`124x124 avg=(72,51,54)`), `3307_10127` (`40x40 avg=(39,44,54)`). Live 20-point file sampling: `3307` 19/20 non-zero, `3324` 19/20 non-zero, `4531` 15/20 non-zero.
- **No recent crashes:** zero `Photos` crashes after `17:39:23` (Round 5), zero `PosterBoard` crashes after `18:02:56` (Round 6), zero `PhotosPicker` crashes.

### 1.2 `PLPositionalASTCImageTable` (Both `CGImage` and Raw ASTC `NSData`) Works Live
- `PLThumbnailManagerCore _thumbManagerForFormatID:` resolves `3307`, `3324`, `4531` -> `PLPositionalASTCImageTable` and `5005` -> `PLThumbFileManagerCore`.
- `createImageWithIdentifier:orPrimitiveIndex:andVersion:outVersionMismatch:` (`idx 0, 1, 10126, 10127`, `ver=1`) returns valid non-black `CGImage`s with `mm=0` across all 3 tables (e.g., `3324[0]` `(75,49,54)`, `3324[10127]` `(38,44,55)`).
- `imageDataWithIdentifier:orIndex:andVersion:width:height:bytesPerRow:dataWidth:dataHeight:dataOffset:outVersionMismatch:` (`probe_astc_rawdata2`) returns exact metadata with `off=0, mm=0`:
  - `3307`: `len=1628`, `40x40`, `bpr=160`, `dw=40 dh=40`
  - `3324`: `len=15900`, `124x124`, `bpr=496`, `dw=124 dh=124`
  - `4531`: `len=14428`, `80x120 / 120x90 / 68x120 / 56x120`, `dw/dh` valid
- Live `CGImageSource` KTX ASTC decode (`3307_0`, `3324_0`, synthetic red) succeeds accurately.

### 1.3 Round 6 `IOSurfaceShared` Fix Is Live & Clean
- `boot-kernel.json` carries `kernel.hybrid-iosurface: 85`, `kernel.hybrid-iosurface-shared: 77`, `kernel.hybrid-iosurface-transaction: 634`.
- `probe_iosurf_clean`: `20/20` consecutive `128x128 BGRA` surfaces -> `nNil=0 nTiled=0 nNoCast=0`; `IOSurfaceYCbCrMatrix = ITU_R_709_2` (and `IOSurfaceGetBulkAttachments(s, outbuf, &olen)` with `size_t *` returns `kr=0, olen=0x84, outbuf[0x3a]=1`).
- *(Minor note: `IOSurfaceSetValue("IOSurfaceCleanAperture", dict)` left `CopyValue` = `nil`, and `SetBulkAttachments2` with a test buffer lacking a dirty-flag header left `out[0..15]=0`; not linked to black thumbnails.)*

### 1.4 `AGXMetalA12` (`22H390` Donor) + `Metal` + `CoreImage` + `CoreVideo` + `CAMetalLayer` Primitives Pass
- `/rootfs/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12` (`4,985,568` B, regular files incl. `ds.g11p` `1,143,472` B; `AGXCompilerCoreG9G12.framework` present).
- Descriptor ABI checked live on `24B156` + disassembled in donor `AGXMetalA12`:
  - `MTLTextureDescriptorInternal` (`size=232`): `x26` offsets match `AGXMetalA12` `0x3f466c..0x3f49a0` and `0x3f6510..0x3f657c` (`pixelFormat +0x08`, `usage +0x68`, `resourceOptions +0x70`, `allowGPUOpt +0x80`, `storageMode +0xd0` patched by `hybrid_macho_fix.py`).
  - `MTLRenderPipelineColorAttachmentDescriptorInternal` (`size=16`): `blendingEnabled` b0..1, `rgbOp` b2..4, `aOp` b5..7, `srcRGB` b8..12, `srcA` b13..17, `dstRGB` b18..22, `dstA` b23..27, `writeMask` b32..36, `pixelFormat` b42..63. All 12 blend/writeMask execution tests (`wm=None/Red/Green/Blue/Alpha/All`, `srcA_1mSrcA`, `sub`, `max`, `premul`, `zero_dst`, `dst_zero`) produce exact pixels.
  - `MTLSamplerDescriptorInternal` (`size=80`): `nearest`, `clamp`, `repeat`, `clamp0`, `mip1_lod1`, and `unnorm` coordinates all return exact pixels.
- `ASTC 4x4 sRGB/LDR` `2D`/`2DArray` (`Shared` & `Private`, `replaceRegion:` & `MTLBlitCommandEncoder copyFromBuffer:toTexture:`), `RP slice=2 level=1`, `MRT` (2 color attachments), `depth+stencil` (`260`), `MTLHeap`/`MTLFence`, `drawIndexedPrimitives` + `instanceCount=2`, `powr_test` (`cc337fff`), `420f` `CVPixelBuffer` -> `CVMetalTextureCache` (`(128,64,220,255)`), `CIContext` (`Metal`) on solid orange & `3324[0]` (`(75,49,54)`), and offscreen `CAMetalLayer` (`pf=80/553/115` with `kCGColorSpaceExtendedSRGB`) all pass.

### 1.5 `Tungsten` (`PXG`) Atlas, Texture Converter, & Real Renderer PSO Pass
- `PXGMetalRenderer` instantiates `PXGPrivateMetalRenderContext` (`supportsSharedTextures=0`); `PXGMetalViewRenderDestination` defaults `pf=80, ds=260, sc=1, csName=11 (kCGColorSpaceExtendedSRGB)`.
- `PXGMetalTextureAtlas` (with `PXGPrivateMetalRenderContext`, `sm=0`, `4092x248`) slots `0..3` uploaded from raw `3324.ithmb` render exact pixels (`(25,17,18)`, `(31,35,26)`, `(52,69,94)`, `(212,214,225)`).
- `PXGMetalTextureConverter createTextureFromCGImage:` works for `sRGB` (`cp=nil`), `DisplayP3` (`cp op=0x615`), `3324[0]` (`fmt=204, cp op=0x615, (72,51,54)`), and `4531[0]` (`fmt=204, cp op=0x615, (73,58,60)`).
- `PXGMetalRenderer _createPipelineStateForColorProgram:shader:shaderFlags:colorPixelFormat:depthStencilPixelFormat:isOpaque:` (`+0x85904`) compiles cleanly for `shaderFlags` `0` and `1<<0..1<<19`, and draws real `3324[0]` non-black across **all 8 pixel formats** (`BGRA8`, `BGRA8_sRGB`, `BGRA10_XR`, `BGRA10_XR_sRGB`, `BGR10_XR`, `BGR10_XR_sRGB`, `RGBA16F`, `RGB10A2`), both `isOpaque=0` and `isOpaque=1`, with `ds=260` (and `flags=1` opcodes `0x20000002`, `0x20000615`, `0x20000006`, `0x20000612` all succeed).
- `Photos`'s live Metal cache (`/rootfs/var/mobile/Library/Caches/com.apple.mobileslideshow/com.apple.metal/`, `Dec 19 22:10`): `libraries.data` (`425,984` B, 35 `MTLB` entries: `Tungsten` `vertex_main`/`fragment_main` + CoreImage `smarttone`/`smartcolor`/`colorcubeopaque`/`highKey`) and `functions.data` (`360,448` B).

## 2. Observed Anomalies & Unproven Leads (Do Not Speculatively Patch)

1. **`Tungsten` `fragment_main` with manual `fc[2] = legacy_image_opcodes = 1` + `fc[7] != 0` (`probe_leg1_matrix`, `probe_l1_vs_l0`):**
   - Outputs `BGRA=(255,0,0,255)` on `pf=80` (ignoring input color R/G/B/W) and **pure black `(0,0,0,1)` on `pf=553` and `pf=115`** (`l1_cc002/006/612/615`, `l2_cc000`), while `l1_cc000` outputs white `(1,1,1,1)` and `l1_cc2_ccA1` outputs white on `pf=80`.
   - `photos_libraries.data` modules `[3], [10], [14], [15], [25], [34]` contain `legacyColorP` + `air.fast_powr.f32`, and `functions.data` has 12 `legacyColorP` strings. However, real `PSO(cp3324, op=0x615)` rendered `3324[0]` non-black on all 8 pixel formats, so this anomaly may simply reflect an invalid manual `fc[2]=1` combination rather than what `Photos` emits.
2. **`PhotosUICore.framework/default.metallib` (`8,172` B):** `fullscreen_frag_photoCell184{Half,Tenth}Resolution_kernel_{12,8}` (`stageIn=[]`, `texture2d<half, read>`) returned `BGRA=(0,0,255,255)` (solid red) for all 3 inputs in `probe_pxc_and_ph_live`. Neither `photos_libraries.data` nor `photos_functions.data` references `photoCell184`.
3. **`MTLSamplerBorderColorOpaqueWhite` (`probe_sampler_rp_rpd_abi`):** `ClampToBorderColor` + `OpaqueWhite` at `uv=(1.5,1.5)` returned `(0,0,0,0)` on `Apple A12 GPU` (`apple5=1`). Unlikely to cause Photos black grid (`PXGMetalRenderer` stores `_clampToEdgeSampler`, `_clampToZeroSampler`, `_mirrorRepeatSampler`), but note for `VectorKit`/shader audit.
4. **`PXGPrivateMetalRenderContext copyBytes:/fastCopyBytes:` on `sm=2`:** returns unwritten ASTC `(255,0,255)` because `priv_copyBytes` (`Tungsten +0x4a1a4`) calls `replaceRegion:` directly (no-op on `Private`). Normal because `PXGMetalTextureAtlas` creates `sm=0` (`Shared`) textures.
5. **Cross-track finding from `@weather-metal-r7` (#45):** `22H390 AGXMetalA12` × `24B156 AGXCompilerCoreG9G12` fails to lower `air.simd_*` / `air.quad_*` intrinsics (`16/52` `QuartzCore.framework/default.metallib` compute/tile kernels fail). `photos_libraries.data` contains `0` `air.simd_*`/`air.quad_*` intrinsics, so that defect does not directly break `Tungsten` shaders, though `QuartzCore` compositing/blur may still be affected.

## 3. Shared Hypothesis & Unverified Boundary

`Photos` **Albums** thumbnails and **1-up full image** work (`UIImageView` / `CALayer.contents`), whereas **Photos Library grid**, **Wallpaper photo picker**, **Weather map (`MKMapView`)**, **Find My map (`MKMapView`)**, and **Weather Moon (`CLKUIMetalQuadView`)** are all pure black — and `@weather-metal-r7` (#45) confirmed offscreen `MapKit.SnapshotService` renders bright `768x768` maps. Every failing surface shares **on-screen `UIKit` + `CAMetalLayer` -> `RenderServer`/`backboardd`** (and all load `SpeedAds2k26.dylib`, though its `roothidepatch` timestamp is `22:27`, after `Photos`'s `22:10` cache).

For Photos specifically, two remaining unverified in-process paths could not be tested while locked (and unentitled CLI binaries receive `PHPhotosErrorNotAuthorized` `5102`/`41011` from `PHPhotoLibrary`):
1. **`PXGDisplayAssetTextureProvider` (`Tungsten +0x5e0c0` / `+0x5e5dc`) -> `PXPhotoKitThumbnailCache` -> `assetsd` XPC** inside `uid=501` sandboxed `Photos.app` / `PhotosPicker.appex` / `PhotosPosterProvider.appex` (whether valid `3324`/`3307`/`4531` bytes actually arrive at `PXGMetalTextureAtlas`).
2. **On-screen `PXGMetalRenderer` (`Tungsten +0xf0b4`) -> `PXGMetalViewRenderDestination` -> `CAMetalLayer` -> `RenderServer`/`backboardd`** (whether valid `CAMetalLayer` drawable contents display black only when composited on screen, or whether `Photos` passes `legacy_image_opcodes=1` / wrong descriptor / fails a `QuartzCore` kernel).

## 4. Phase 2 Plan (Discriminating Live Test First — No Speculative Patches)

1. **Unlocked live telemetry (smallest discriminating test):**
   - Run host `idevicesyslog` (filtering `Photos`, `PhotosPicker`, `PhotosPosterProvider`, `PosterBoard`, `assetsd`, `backboardd`, `RenderServer`, `Tungsten`, `Metal`, `AGX`, `QuartzCore`) while unlocking, scrolling **Photos Library grid**, and opening **Wallpaper -> Photos picker**.
   - Simultaneously test A/B with `SpeedAds2k26.dylib` disabled (if enabled) and check whether `Photos` `com.apple.mobileslideshow/com.apple.metal/` regenerates cleanly after clearing stale caches.
   - Check `Tungsten` `+0x5e5dc` (`_requestQueue_handleThumbnailData:...`) vs `+0xf0b4` (`_renderToCommandBuffer:...`) if needed (e.g., logging-only probe or `lldb` / tiny diagnostic tweak if authorized) to split: **(a)** nil/zero `thumbnailData` from `assetsd`, **(b)** `legacy_image_opcodes=1` black output from `PXGMetalRenderer`, or **(c)** `CAMetalLayer` -> `RenderServer` black presentation (shared with `@weather-metal-r7`).
2. **Fix ownership & fresh-install integration (once live root cause is isolated):**
   - If shared `QuartzCore` / `AGXMetalA12` × `AGXCompilerCoreG9G12` defect (`air.simd_*`/`air.quad_*` lowering or `CAMetalLayer` presentation): fix in `scripts/hybrid_macho_fix.py` (`_apply_agx_hybrid27_abi_patches`) with donor-SHA verification + unit tests, rebuild `donor-overlay`, and verify in `hybrid_rootfs.py` / fresh-install path.
   - If `Tungsten` / `PXG` / `Metal` descriptor ABI delta: complete the `22H390` vs `24B156` `Metal.framework` `_private` struct diff and bridge in `hybrid_macho_fix.py` with semantic anchors (no fixed offsets).
   - If `Photos`/`assetsd` XPC or sandbox denial: add targeted, fail-closed resolver/shim with fresh-install integration in `device/fetch_payloads.sh` -> `scripts/device_provision.py` -> `device/sshrd_hybrid_transplant.sh` (or kernel resolver plan).
   - Verify post-fix on hardware: Photos Library grid (8,858+ items), Wallpaper photo picker, Albums thumbnails, 1-up full image, plus Weather map/Moon and Find My map, across clean lock/unlock and reboot.
