# Round 14: Avatar stale DB proof and FairPlay `86b50be` verification

- **Date:** 2026-12-29
- **Repo:** Liter8 `main` @ `c5e6c86`
- **Device:** `iPhone11,6` (`d331pap`), `24B156` userland on `22H390` kernel (`xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`), RootHide, booted normally.
- **Evidence labels:** `[HW]` live device probe, `[LOG]` persisted device log, `[STATIC]` binary/manifest inspection, `[INFER]` reasoning.
- **Scope:** No source code changes, no DFU/SSHRD/reboot, no user DB mutations, no contact names/pixels/serials/ECIDs/keys recorded.

## 1. Photos/Contacts avatar (`ABThumbnailImage` `format=0` 267×267 + green fill)

**Status:** **Fixed on device (2026-12-29 `[HW]`).** Deleting the two stale pre-`d990e9c` `ABThumbnailImage` `format=0` rows (after backing up `AddressBookImages.sqlitedb*`) and re-saving the contact photo in Contacts restored clean avatar rendering in Photos and Contacts. Historical Round 14 evidence follows below.

### Key timeline evidence (`[HW]` / `[STATIC]`)

| Artifact / Commit | Timestamp (`+0700`) | Significance |
| --- | --- | --- |
| `AddressBookImages.sqlitedb-wal` on device | `2026-12-19 15:12:38` | Last write to thumbnail DB (never rewritten since; only `-shm` touched at `2026-12-29 09:16:42`). |
| `59354ae` (`IOSurfaceShared` layout) | `2026-12-19 16:20:32` | Committed 1 h 08 m **after** thumbnail write. |
| `d990e9c` (`IOSurfaceShared` map stride `0xb8 -> 0xd0`) | `2026-12-19 19:29:11` | Committed 4 h 17 m **after** thumbnail write; confirmed present in `patch-records/boot-kernel.json` (`alloc-size` `0x2cea680`, `map-slot-size` `0x2cf4a90`). |
| `ContactsUI.Posters/PosterSnapshotCache.bundle` | `2026-12-19 22:24:54` | Written after `d990e9c`. |
| `1706129` (unsignaled IOSurface transaction eviction) | `2026-12-23 13:37:13` | Also present on current boot. |

### `ABThumbnailImage` header evidence (`[STATIC]`, non-pixel markers only)

- `format=0` rows (`rowid=1`, 28,748 B; `rowid=3`, 24,640 B) are JFIF JPEG (`SOI | APP0(JFIF 1.1 dpi=72x72) | APP1(Exif, 76 B) | SOF0(320x320) | DHT×4 | DQT×2 | DRI(20) | SOS@693`), matching the Apple hardware JPEG encoder marker sequence.
- `format=5` rows (`rowid=2`, 640×661; `rowid=4`, 320×320) route through `CGBitmapContext` (RGB555, `bitmapInfo=0x1006`) in `AddressBookLegacy` `_ABImageUtilsCreateScaledImageData`, bypassing the `420v` `IOSurface` path.
- `AddressBookLegacy` (`24B156`) has no direct `CMPhoto`, `AppleJPEG`, `CoreVideo`, `VTPixelTransfer`, or `IOSurfaceAccelerator` imports; `format=0` uses `ImageIO` (`CGImageSourceCreateThumbnailAtIndex` + `CGImageDestinationCreateWithData(public.jpeg)` with `bitmapInfo=0x2006` and optional `kCGImagePropertyDPIWidth/Height = 72.0 * scale`).

### Live probes on current booted kernel (`[HW]`)

Every probe returned full `320x320` output with zero green pixels and no `267x267` shrink:

- `IOSurfaceAcceleratorTransferSurface` `420v -> 420v` (`320->320`, `640->320`, `bpr=0(384)/320/384`): all `nz=102400`, `last=(319,319)`.
- `IOSurfaceAcceleratorTransferSurface` `BGRA -> 420v` (`320/384/640 -> 320`) + 5 new `24B156` flag keys (`SymmetricScaling`, `DefaultChromaDownsample`, `LegacyOddSizeYCbCrPixelExtension`, `BorderFillOddSizeYCbCr*`, `HistogramPixelBins`): all `nz=102400`, `last=(319,319)`.
- `IOSurfaceAcceleratorTransferSurface` concurrent `slots 0..9`: `bad=0`.
- `IOSurfaceAcceleratorTransformSurface` (`640->320`, `320->320`, with/without `SymmetricTransformKey`): all `nz=102400`, `last=(319,319)`.
- `VTPixelTransferSessionTransferImage` (`BGRA`/`420v`/`420f` -> `420v`/`420f`) and `VTCreateCGImageFromCVPixelBuffer` -> JPEG: all `320x320`, `red=102400`, `green=0`.
- `ImageIO` `CGImageSourceCreateThumbnailAtIndex` + `CGImageDestination` (`public.jpeg`, exact `0x2006` + `DPI=72*{1,2,3}`, `Orientation={0,1,3,6,8}`, `ShouldCacheImmediately`, `SubsampleFactor=2`, `ImageMaxPixelSize=320`, `AddImageFromSource`, `640x661->320`): all `320x320`, `red=102400`, `green=0`. `plain_jdest_320` emitted the exact same hardware JPEG marker layout (`DRI(20)`) cleanly.

### Static ABI diffs (`[STATIC]`)

- `IOSurfaceAccelerator.framework` (`22H390` vs `24B156`): core `0x1b0` struct (`srcRect` `+0x28`, `dstRect` `+0x60`) and `selector 0x1` are unchanged. Six new `+0x20` flag bits (`47, 54, 55, 56, 57, 58`) and `selector 0xa` (`_IOSurfaceAcceleratorSetProperty`) were added; none rewrite output geometry.
- `AppleM2ScalerCSCDriver` (`265.0.0` in both): grew +723 KB in `24B156` (MSR26–30, `ASE API V3/V4`, `PrecisionScalingFactor`, `BorderFillOddSizeYCbCr*`, removed strict `SCALER_PROPERTIES_EXTENTS` size check).
- `CMPhoto` (`22H390` vs `24B156`): unchanged scaling/alignment API set. `ImageIO` (`24B156`) added `CMPhotoScaleAndRotateSessionTransformImage` only in the `preserveGainMapFromSource` auxiliary path.
- `AppleJPEGDriver`: identical exported symbol set (`nm -gU`); only new bounds checks and EDT/clock validation strings.
- Note: an initial `m2probe_opts.c` run printed `nonzero=86704` with `bpr=384`, caused by passing `kIOSurfaceBytesPerRow` without `kIOSurfacePlaneInfo` on a planar `420v` surface; repeating with proper `kIOSurfacePlaneInfo` (`bpr_check`) gave `nz=102400` on all cases.

### Next step (operator approved 2026-12-29)

Back up `/private/var/mobile/Library/AddressBook/AddressBookImages.sqlitedb*`, clear `ABThumbnailImage` `format=0` rows, let Contacts regenerate them on the current kernel, and check whether the regenerated `320x320` thumbnails are clean.

## 2. Apple Music lossless `-42650` (`FairPlayIOKit` selector `0x12`)

**Status:** **Resolved in Round 15 (`79c4abf`, 2026-12-29 `[HW]`).** Live capture isolated the single failing opcode `0x708616208c871d43` (AOCP policy query), bridged by `KernelHybridFairPlayAOCPQueryResolver`; Apple Music lossless plays with `0` `-42650`/`-4275x` hits. See [ROUND15_FAIRPLAY_AOCP_QUERY](ROUND15_FAIRPLAY_AOCP_QUERY.md). Historical Round 14 state follows below.

### Verified state (`[STATIC]` / `[HW]` / `[LOG]`)

- `Ramdisk/Kernelcache.im4p` (Dec 25 18:03, SHA-256 `4ae9e25d421b8366948a39da256190c76398e7d04f38c89f11a4798518ef8574`) matches `patch-records/boot-kernel.json` (2,223 records).
- All 22 FairPlay shim records (`kernel.hybrid-fairplay-create.shim.0..20` at `0xe49cc8..0xe49d1b` + `.site` at `0x26f3b2c`) match `/tmp/r14fp/kc-new.raw` with **0 mismatches**.
- Static instruction audit and `verify_guard_sim.py` pass with zero defects: `0xf4272de7756d1401` diverts to `k22 0xfffffff0096dc82c` (`st=0, out=(36,48)`), and non-matching opcodes restore `x8`/`x10`/`x11`/`NZCV`/`sp` and follow the stock `braa x9, x17` path.
- `[LOG]` Today's boot logs (`Persist/000000000000023{c,d,e}.tracev3`, `mediaplaybackd` pid 286, `Music` pid 4497) still record `Error Domain=CoreMediaError/AVFoundation -42650`.
- `[STATIC]` Prior `/tmp/r14fp/cap-next.log` (Dec 25 21:58) only captured the startup 80-byte selector `0x12` call (`status=0`, `out_1.bin`); it timed out (`EOFError`) before capturing a failing 48-byte playback request.

### Exact `flags==0` BST diff (`/tmp/r14music/real_bst_ops.out`)

`k22` has **19** real opcodes, `k24` has **25** real opcodes, **0** removed, **6 `k24`-only**:

| Opcode | Role / Status |
| --- | --- |
| `0xf4272de7756d1401` | Create handle in `0xafa94a0` pool (`out=(36,48)`). **Guarded by `86b50be`.** |
| `0x9273a192b15e9f05` | Destroy handle in `0xafa94a0` pool (`out=(28,32)`). **Unguarded** -> `k22` miss `-42650`. |
| `0x708616208c871d43` | AOCP policy query `op 0x1b6e` (`out=(40,48)`). **Unguarded** -> `k22` miss `-42650`. |
| `0x08ea7b521936e30b` | Reads `0xafb18e8`/`0xafa9268`/`0xafb0cb8/cd0` (2 attrs). **Unguarded** -> `k22` miss `-42650`. |
| `0xd2554867f82d7e7f` | Reads AOCP global `0xafa9490`/`0xafb0cc0` (0 attrs). **Unguarded** -> `k22` miss `-42650`. |
| `0xf74d65343fc20c68` | Unclassified `k24`-only leaf (omitted from `rec_454.md`). **Unguarded** -> `k22` miss `-42650`. |

*(Internal BST pivots such as `0x56b12b4092a43582` and `0x9212f4b55996ae2a` appear in both `k22` and `k24` `real_bst_ops.out` pivot lists, not as removed `flags==0` leaves.)*

### Next step (operator approved 2026-12-29)

Restart `lskdd` (operator approved), run `l8-debugserver16 --waitfor=lskdd` + `skipcall` (both already in jbroot) while tapping a lossless track in Music to capture the failing selector `0x12` request/response (and check whether the `86b50be` shim at `0xe49cc8` ran cleanly on a preceding `0xf4272de7756d1401` call before another unguarded opcode missed). No speculative FairPlay patch was written.

## Addendum (2026-12-29): execution results

### Avatar: resolved on device

- Backed up `AddressBookImages.sqlitedb{,-wal,-shm}` to Data
  `/private/var/root/Library/Liter8/r14-ab-bak-20261229/`.
- Deleted the two `ABThumbnailImage` rows with `format=0`; the remaining two
  `format=5` rows and the full-size rows were untouched (`integrity_check = ok`).
- Contacts did not regenerate the deleted rows by opening alone; the avatar
  went blank. The operator re-saved the contact photo in Contacts, after which
  the Photos profile avatar rendered correctly. No repository change needed.

### Apple Music lossless: live selector-0x12 capture with tunnel material

- A second live capture (`l8-debugserver16 --waitfor=lskdd` + `skipcall` +
  hardware breakpoint on `IOConnectCallStructMethod`) recorded **2,034
  selector-0x12 calls** in one lskdd process, together with the `sel 0x6`
  buffers: 37-byte request input and 41-byte response (`ucSetSecureTunnel`).
- **Every failing call is an 80-byte `SendFPMessage` returning `-42650`
  (436 times).** No other request size failed in this session; 48-byte and
  64-byte calls all succeeded (the 48-byte guarded create-handle path returns
  `(36,48)`).
- The startup 80-byte call succeeds (`(69,80)`). Even with the captured 37/41
  tunnel material injected into the `k22` emulator, the first 80-byte message
  decrypts to a valid k22 opcode; subsequent messages do not match a stateless
  decrypt, indicating the session key/state rotates after a message (the kext
  invokes a kernel random-fill helper during response construction and updates
  two 37/41-byte state regions). Identifying the failing 80-byte opcode needs
  either correct state-rotation emulation or a different discriminator.
- Raw captures and tunnel material remain transient under `/tmp/r15` (never
  committed).
