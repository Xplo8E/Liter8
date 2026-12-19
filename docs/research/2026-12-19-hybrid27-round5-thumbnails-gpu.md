# Hybrid27 Round 5: Thumbnails, GPU Composition, and `IOSurfaceShared` ABI Analysis

- **Date:** 2026-12-19
- **Track:** 4 (`thumbnails-gpu-comp`)
- **Target:** `iPhone11,6` (`d331pap`), `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel (`964`-record `boot-hybrid-sep`)
- **Status:** Root cause #1 proven statically and live on hardware; semantic fix implemented in `KernelHybridIOSurfaceSharedResolver` (`76` in-place records). Symptoms 2–4 analyzed with concrete next-step hypotheses separated from confirmed evidence.

## 1. Symptoms Under Investigation

1. Photos Albums thumbnails and TikTok avatars render at wrong resolution with a green background in empty space (full photo views normally).
2. Photos Library occasionally shows pure black thumbnails (tapping opens the image).
3. Swiping an app in Recents turns the background pure white until exiting Recents.
4. After customizing wallpapers, Settings goes black (customizing itself succeeds).

## 2. Confirmed Root Cause #1: `IOSurfaceShared` Shared-Memory Layout Shift (`+0x30 -> +0x34`, `0xb8 -> 0xd0`)

`KernelHybridIOSurfaceResolver` (`85` records) bridges only the IOKit external-method IPC structs for `sel[27]` (`set_bulk_attachments`) and `sel[28]` (`get_bulk_attachments`) between `0xa0` and `0x90` bytes. It does **not** migrate the mapped `IOSurfaceShared` struct (`[IOSurface + 0x178]`, authenticated with PAC discriminator `0xa39b`), whose layout changed between `22H390` and `24B156`:

| Field | `22H390` kernel | `24B156` kernel & `IOSurface.framework` |
| --- | --- | --- |
| Header | `+0x00 .. +0x2f` | `+0x00 .. +0x2f` (identical) |
| `isMemoryRegionUsed` | absent | `+0x30` (`uint8_t`, 3 B pad `+0x31..+0x33`; `kc24` `0xfffffff009bf1714: strb w8, [x16, #0x30]`) |
| `bulkAttachments` | `+0x30 .. +0xa3` (`0x74` B) | `+0x34 .. +0xb7` (`0x84` B; `_IOSurfaceClientGetBulkAttachments` copies `0x84` B from `shared + 0x34`) |
| `YCbCrMatrixIndex` | `+0x6a` | `+0x6e` (`_IOSurfaceClientGetYCbCrMatrix`: `ldrb w8, [x8, #0x6e]`) |
| `compressedTileDataRegionMemoryUsed[0..4]` | `+0xa4 .. +0xb7` (`+0xa4 + 4*p`) | `+0xb8 .. +0xcb` (`+0xb8 + 4*p`) |
| Slab slot allocation size | `0xb8` (`0xfffffff009cee680: mov w2, #0xb8`) | `0xd0` (`0xfffffff009c08e3c: mov w2, #0xd0`) |

### Static Audit of `22H390` `com.apple.iokit.IOSurface`

- Exhaustive scan of `com.apple.iokit.IOSurface.__TEXT_EXEC` (`vm 0xfffffff009cd1670`, `fo 0x2ccd670`, `size 0x2ddf8`) found:
  - `97` total `movk xN, #0xa39b, lsl #48` sites (`0` in other kexts).
  - `76` `ldr xN, [xM, #0x178]` instructions, **0** without a nearby `0xa39b` PAC tag.
  - `2` unrelated `autda` sites (`0xfffffff009ce2948`, `0xfffffff009ce2990`) loading `[obj, #0x2f0]` (a 5-element array pointer), excluded cleanly.
  - `75` direct `IOSurfaceShared` instructions accessing offsets `>= 0x30`:
    - `73` `bulkAttachments` sites (`+0x30..+0xa0` -> `+0x34..+0xa4`, delta `+4`), including all `5` `YCbCrMatrixIndex` sites (`0x6a -> 0x6e`: `0xfffffff009cd8a30`, `0xfffffff009cdde3c`, `0xfffffff009cde804`, `0xfffffff009cde83c`, `0xfffffff009ce587c`) and `ldp w9, w10, [x16, #0x80] -> #0x84` (`0xfffffff009ce072c`).
    - `2` `compressedTileDataRegionMemoryUsed[0..4]` sites (`+0xa4 -> +0xb8`, delta `+0x14`: `0xfffffff009cd7b14`, `0xfffffff009ce2aa8`).
  - `1` sole `IOSurfaceShared` slab-allocation size constant (`0xfffffff009cee680: mov w2, #0xb8 -> mov w2, #0xd0`), calling `slab_alloc` (`0xfffffff009cee724`; sole caller of `alloc_shared_pair` `0xfffffff009cee640` is `0xfffffff009cd6388`). The other two callers of `slab_alloc` allocate unrelated pools of size `0x40` (`0xfffffff009cee6e0`) and `0x08` (`0xfffffff009cead44`).
  - `slab_alloc` dynamically computes `0x4000 / x20` (`78` slots per 16 KiB slab; `78 * 0xd0 = 16224 <= 16384`) at `0xfffffff009cee8dc`, addresses slots with `madd x0, x9, x20, x8` at `0xfffffff009cee918`, and calls `bzero(slot, x20)` for the full `0xd0` bytes at `0xfffffff009cee928`.
  - Unaligned SIMD/scalar instructions created by `+4` shifting (`str`/`ldr q` at `0x30/0x50/0x70`, `str`/`ldr x` at `0x60`, `str`/`ldr d` at `0x68/0x80`) are encoded as unscaled `stur`/`ldur` (signed 9-bit byte offset). `IOSurfaceShared` is mapped as Normal cached memory (not Device memory), where unaligned scalar/SIMD accesses are architecturally valid on ARM64. All 21 unique replacement instruction forms were round-trip disassembled with `r2`.
  - Derived pointers (`add x8, x16, #0x30 -> #0x34`) are **not** propagated as root base registers, preventing double-shifting of subsequent `[x8, #sub]` accesses.
  - `24B156` `bulkAttachments` new fields (`dirtyMask` bits `18..21`: `0x66`, `0x74..0x7f`, `0x80..0x81`, `0x82..0x83`) sit at `shared + 0x9a` and `shared + 0xa8..+0xb7`, strictly disjoint from `compressedTileDataRegionMemoryUsed` (`+0xb8..+0xcb`), and remain cleanly zero-initialized.

### Live Hardware Reproduction & Proof (`iPhone11,6` on `964`-record `boot-hybrid-sep`)

1. **Direct bulk-attachment 4-byte shift proof (`check_bulk_raw`):**
   - `IOSurfaceSetBulkAttachments2` writing `CleanAperture = {1000, 1, 750, 1, 0, 1, 0, 1}` (`bulk[0x00..0x1f]`) returned `kr=0x0`.
   - `IOSurfaceGetBulkAttachments` (`len=0x84`) returned:
     - `00: 01 00 00 00 ee 02 00 00 01 00 00 00 00 00 00 00`
     - `10: 01 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00`
     (exact `-4`-byte shift: `1000` dropped, `1, 750, 1, 0, 1, 0, 1, 0` shifted left).
   - `IOSurfaceCopyValue("CleanAperture")` returned `nil` (denominator shifted to `0`).
   - `IOSurfaceSetYCbCrMatrix(7)` landed at `out[0x36]` (`shared+0x6a`) instead of `out[0x3a]` (`shared+0x6e`); `IOSurfaceGetYCbCrMatrix()` returned `0`.
2. **Exact pixel match with `VTPixelTransferSession` & `IOSurfaceAccelerator`:**
   - Clean macOS-encoded solid-red `(240, 20, 20)` JPEGs decoded via `CGImageSource` or `CGImageCreateWithJPEGDataProvider` shrink active content by `w/align_up(w, 64)` and `h/align_up(h, 64)` with `YCbCr=(0,0,0)` green `(0, 135, 0)` border padding:
     - `mac_jpg_full 1000x750`: `red=712726 grn=35568 r0_gx=976 c0_gy=732` (`1000^2/1024 = 976.56`, `750^2/768 = 732.42`).
     - `mac_jpg_sub2 500x375`: `red=178242 grn=8404 r0_gx=488 c0_gy=367` (`500^2/512 = 488.28`, `375^2/384 = 366.21`).
     - `mac_jpg_th256 256x192`: `red=46563 grn=2153 r0_gx=250 c0_gy=188` (`256*1000/1024 = 250`, `192*750/768 = 187.5`).
     - `mac_jpg_th120 120x89`: `red=7488 grn=3010 r0_gx=118 c0_gy=65` (note: PNG `th120 1000x750` also outputs `120x89` with `red=10680 grn=0`, so `89` is normal ImageIO rounding, while `grn=3010` and `c0_gy=65` are `750/1024 * 89 = 65.18` from the uncropped padded decode surface).
     - `mac_jpg_cgdirect 1000x750`: `red=712726 grn=35568 r0_gx=976 c0_gy=732`.
     - Aligned sizes (`1024x768`, `1024x1024`, `512x512`) produce `grn=0`.
     - `png_full 1000x750` and `png_th120 1000x750` both produce `grn=0`.
   - `IOSurfaceAcceleratorTransformSurface` (`1024x768` active `1000x750` -> `1000x750`) with `NULL` `srcRect` produces `red=714430 grn=35568 br=(0,135,0)`; with explicit `uint64_t` `srcRect = {0, 0, 1000<<16, 750<<16}` produces `red=750000 grn=0`.
   - `VTPixelTransferSession` with `kVTScalingMode_CropSourceToCleanAperture` on a `1024x768` `IOSurface` (active `1000x750`, `CleanAperture = 1000x750`) produces `st=0 red=714430 grn=35568 br=(0,135,0)` — **exact match**.
   - Device-encoded `dev_red_1000x750.jpg` decodes cleanly on macOS (`1000x750 red=750000 grn=0 blk=0`).
   - `IOSurfaceAccelerator` `_prepareTransformBuffersAndOptions` (`0x28c80ea84`) directly calls `IOSurfaceGetBulkAttachments(src, buf, &0x84)` and reads `buf[0x3d]` (`sp+0x8d`).
   - **Mechanism:** Because `24B156` reads `bulkAttachments` from `shared + 0x34` while `22H390` writes at `shared + 0x30`, `CleanAperture`, `YCbCrMatrix`, `ColorPrimaries`, `TransferFunction`, and `HDR` metadata are corrupted/zeroed across `ImageIO`, `CMPhoto`, `VideoToolbox`, `IOSurfaceAccelerator`, and `QuartzCore`, causing hardware-aligned JPEG decode surfaces to scale without cropping to `CleanAperture` and exposing zero-filled `YCbCr=(0,0,0)` margin as `(0, 135, 0)` green.

## 3. Semantic Fix & Coordinator Integration Snippets

Added standalone, zero-cave resolver (no shared wiring files modified, avoiding cross-track merge conflicts; non-hybrid `boot-sep` stays `274`):

- `Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOSurfaceSharedResolver.swift` (`76` in-place 4-byte records inside `com.apple.iokit.IOSurface.__TEXT_EXEC,__text`)
- `Tests/Liter8CoreTests/KernelHybridIOSurfaceSharedResolverTests.swift`

Integration snippets for coordinator wiring (`964 -> 1040` standalone, `+76` records):

- `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift` (after line 196):
  ```swift
  + KernelHybridIOSurfaceSharedResolver().resolve(in: image)
  ```
- `Sources/Liter8CLI/Support.swift` (after line 65 and line 319):
  ```swift
  "hybrid-iosurface-shared": KernelHybridIOSurfaceSharedResolver.name,
  ```
  ```swift
  case KernelHybridIOSurfaceSharedResolver.name:
      try options.requireNoTuning(resolver: name)
      return try KernelHybridIOSurfaceSharedResolver().resolve(in: image)
  ```
- `Sources/Liter8CLI/PatchCommands.swift`: list `hybrid-iosurface-shared` in kernel resolver help text.
- `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift`: bump expected `boot-hybrid-sep` record count by `+76`.

## 4. Analysis of Symptoms 2, 3, and 4 (Separate from Verified Fix)

These symptoms were **not** patched speculatively; each needs re-testing on hardware after `KernelHybridIOSurfaceSharedResolver` boots:

- **Symptom 2 (Photos Library occasional pure black thumbnails):**
  - `compressedTileDataRegionMemoryUsed[0..4]` previously read OOB past `22H390`'s `0xb8`-byte `IOSurfaceShared` slot (`+0xb8` vs `+0xa4`), and `bulkAttachments` (`GammaLevel`, `ColorPrimaries`, `TransferFunction`, `EDRFactor`, `ContentHeadroom`, `CleanAperture`) were shifted `-4` B. `Metal` clear to `BGRA8` `IOSurface`, `CoreImage` Metal scale, and `ASTC_4x4_LDR` texture creation all succeeded live.
  - **Next check after reboot:** verify whether black `.ithmb` thumbnails stop reproducing once `IOSurfaceShared` is fixed and thumbnails are regenerated; if any persist, capture a live `idevicesyslog` trace while scrolling Photos Library and check `HEIC` encode/decode.
- **Symptom 3 (Recents swipe background pure white) & Symptom 4 (Settings black after wallpaper customization):**
  - `QuartzCore` imports `_IOSurfaceGetBulkAttachments`, `_IOSurfaceGetYCbCrMatrix`, `_IOSurfaceQueryTransactionList`, and `_IOSurfaceAppendTransaction`.
  - `IOSurface` `sel[58]` (`IOSurfaceQueryTransactionList`) is absent in `22H390`, producing `backboardd(IOSurface)[72] <Fault>: IOSurfaceQueryTransactionList got non-success return from kernel` ~60x/s (not yet proven to cause Recents white background; needs caller disassembly in `QuartzCore` after resolving DSC stub addresses).
  - `QuartzCore.framework/default.metallib` (`8,682,464` B) contains `g12p` + AIR only with empty `default.pipelinelib/` (`AGXMetalA12.bundle` has the reconstructed `4,985,568` B binary and regular-file `ds.g11p`).
  - `IOGPUFamily` dispatch tables (`22H390` vs `24B156`, stride `24`, `56` entries duplicated): `22H390` has `(0, 16, 0, 0xffffffff)` before `(0, 1032, 0, 16)` (already bridged by `KernelHybridIOGPUResolver`); `24B156` entry `25` changed `(4, 0xffffffff, 0, 0) -> (4, 0xffffffff, 1, 0)` (not yet audited for Recents/Settings impact).
  - `IOMobileFramebuffer` `24B156` `_kern_SwapSet*` writes offsets `[0x366..0x46e]` (`swap_struct + 0x352..`, including `SwapSetParams` `+0x366/+0x3a6..+0x3b4`, `SwapSetBrightness` `+0x36c/+0x376`, `SwapSetDisplayEdr` `+0x372/+0x396`, `SwapSetDisplayEdrHeadroom` `+0x374/+0x3fe`, `SwapSetAmbientLux` `+0x42a/+0x42e`), which `KernelHybridIOMFBResolver` currently zeroes (`[0x352..0x513]`). `AppleMobileDispH11P` `0x352`/`0x354` hits (`0xfffffff00917781c`, `0xfffffff009170188`) were driver-object ivars, not confirmed `SwapEnd` struct reads. No speculative `IOMFB` change was made.
  - Note: `IOSurfaceShared` corruption also directly affects `QuartzCore` color-space / HDR / backdrop surfaces, so **re-test Symptoms 3 and 4 first on the `IOSurfaceShared`-patched boot** before adding any `IOSurfaceTransaction`, `IOGPUFamily`, `IOMFB`, or `default.metallib` changes.

## 5. Verification

- `git diff --check`: exit `0` (verified after final edits).
- `swift test -c release --filter 'KernelHybridIOSurfaceSharedResolverTests|KernelHybridIOSurfaceResolverTests'` (run in scratch mirror `/tmp/liter8_t4_verify` symlinking main `vendor/{libimg4-spm,idevicerestore}`): `TEST_EXIT=0`, **6/6 executed, 0 failed, 0 skipped** (1.272 s):
  - `KernelHybridIOSurfaceSharedResolver` (3/3): synthetic aligned/unaligned (`stur`/`ldur`, `ldp w`, `add` with derived sub-offset preserved, unrelated `[x0,#0x2f0]` excluded) + idempotent re-resolve/re-apply; negative guards (duplicate allocator, missing bulk/tile sites, tampered `slab_alloc` `bzero`, mixed `0xd0`/`0x30` state, partial forbidden-gap `0xa4`/`0x30` state); exact `22H390` kernelcache (`76` records: `1` allocator + `73` bulk + `2` tile, `0` overlap against all 13 sibling hybrid resolvers, idempotent re-resolve/re-apply, `24B156` `kc24.bin` rejected).
  - `KernelHybridIOSurfaceResolver` (3/3): synthetic plain/chained + negative guards + exact `22H390` disjointness (`85` records).
  - Non-hybrid `boot-sep` (`274` records) and shared wiring files (`KernelPlanResolvers.swift`, `Support.swift`, `PatchCommands.swift`, `ReleaseFixtureTests.swift`) were not modified.
- Note on initial test run caught and fixed before final run: forward `LDUR`/`STUR` (`0x8c -> 0x90`) was kept unscaled instead of promoting to `STR`, `encodingNote` was canonicalized so `PatchRecord.summary` matches identically on re-resolve (`rerun == records`), and `negativeGuards` partial-state check was updated to test genuinely forbidden shifted gaps (`0x30` in `isMemoryRegionUsed` slot and `0xa4` in `[0xa8, 0xb8)`).
- Hardware boot verification: **unverified** (requires coordinator wiring, boot kernelcache rebuild, and reboot).
- Discriminating hardware test after reboot:
  1. Re-run `check_bulk_raw`: `IOSurfaceGetBulkAttachments` returns `1000, 1, 750, 1, 0, 1, 0, 1` at `0x00..0x1f`, `CopyValue("CleanAperture")` matches, and `IOSurfaceGetYCbCrMatrix()` returns `7` after `IOSurfaceSetYCbCrMatrix(7)`.
  2. Re-run `mac_jpg_full 1000x750`, `mac_jpg_th120 1000x750`, and `VT CropSourceToCleanAperture`: `grn=0`.
  3. Visually check Photos Albums thumbnails, TikTok avatars, Photos Library scrolling, Recents swipe, and Settings after wallpaper customization.

## 6. Deployment Notes

- **Boot kernelcache rebuild + reboot required** after wiring `KernelHybridIOSurfaceSharedResolver`.
- **SSHRD rootfs deploy NOT needed.**
- **Device `/var/tmp` cleanup note:** `/bin/unlink` and `unlink` are absent from minimal SSH `PATH`; temporary probe files placed under `/var/tmp/` (`ascii_green`, `cbr`, `cca`, `dev_red_1000x750.jpg`, `green_locate_probe2`, `iosa_test`, `iosa_u64_test`, `js_probe`, `js_probe2`, `mac_red_1000x750.jpg`, `mac_red_4032x3024.jpg`, `p_gpu`, `thumb_gpu_probe`) remain until removed via `$JBROOT/usr/bin/rm` or reboot.
