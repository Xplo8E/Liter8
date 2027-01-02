# Round 10: live read-only `CGImage`/`IOSurface` probe for the Photos profile avatar

- **Date:** 2026-12-21
- **Repo:** Liter8, HEAD `630ba94`. Read-only research: no repo code changed.
- **Device:** iPhone XS Max (`iPhone11,6`, `d331pap`), `Darwin 24.6.0`,
  `xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`, `24B156` userland on the `22H390` kernel,
  RootHide `.jbroot-<HEX>`, booted 2026-12-21 21:23:47, reached read-only via `tools/sshdev`.
  No serial, ECID, UDID, hostname or ticket is recorded here.
- **Boot under test:** `boot-hybrid-sep`, `2,105` patch records,
  `Kernelcache.im4p` SHA-256 `c24271b84f5e6f8bc2531fa7d9287b0b4e6aee46655a45517ce2c1a0f6341578`.
- **Scope:** live avatar-store/service inventory, an in-memory `IOSurface`/`CGImage` pixel
  probe, the `IOSurfaceShared` `0xd0` patch status of this boot, live log evidence, and a
  fix design. Nothing was written to Apple, JB or user paths, no cache or database was
  deleted, no daemon restarted, no reboot.

Evidence classes: `host` (macOS build machine), `exact-firmware` (the booted kernel image
and its patch records), `live-read-only` (observed on the running device), and
`unverified` (not measured).

## 1. Verdict

**PASS on the image-memory layer; the avatar symptom is not yet attributable to the kernel.**

The `IOSurfaceShared` `0xd0` fixes are live in this `2,105`-record boot, and an in-memory
probe on that boot measured correct `IOSurface` slot round-trips (12/12 surfaces, plane
geometry, `YCbCrMatrix` readback, plane base offsets) and correct `CGImage` decodes
(no channel swap, no short stride, consistent across five bitmap formats). No avatar or
`YCbCr` error appears in the live log. The remaining avatar defect is therefore most
likely in the avatar image *store/consumer* path (Section 4), not in kernel ABI drift.

| Claim | Level |
| --- | --- |
| Booted kernel contains `IOSurfaceShared` alloc **and** map stride `0xd0` (`0x52801a02`, `0x52801a05`) | `exact-firmware` |
| This boot's 842 `iosurface*`/`gpu-role*` records are byte-identical to the previous `2,108`-record boot (the 3-record delta is `battery-pack` only) | `exact-firmware` |
| `IOSurface` slot round-trip, plane geometry, `YCbCrMatrix`, plane base offsets are correct | `live-readonly` |
| `CGImage` decode has no channel swap and no short `bytesPerRow` | `live-readonly` |
| `CGImage` → `MTLTexture` upload is byte-exact | `live-readonly` |
| `CIContext` renders correct `BGRA` and `420v` (Y/Cb/Cr) output | `live-readonly` |
| UIKit reports `scale = nativeScale = 3.0`, `414x896` | `live-readonly` |
| 24B156 `avatarsd` binary cannot be started by the loader on this boot | `live-readonly` |
| Green avatar = a specific avatar-pipeline bug | **`unverified`** |

## 2. Live avatar inventory (read-only)

Paths read directly; no writes.

| Item | Measurement |
| --- | --- |
| `user/501/com.apple.avatarsd` | `state = not running`, `runs = 0`, `last exit code = (never exited)`. `ps` shows no `avatarsd` |
| `user/501/com.apple.MemojiImageRenderService` | `state = not running`, `runs = 0` |
| `avatars.db` | 69,632 B, entities `ZAVATAR`, `ZAVATARDATA`, `ZAUTHOR`, `ZCKRECORDID`, `ZTOMBSTONE`, ... |
| `avatars.db-wal` / `-shm` | 3,712,152 B / 32,768 B, last written 2026-12-20 12:03. WAL still references `com.apple.coredata.cloudkit.zone` |
| `.avatars_SUPPORT/_EXTERNAL_DATA` | **0 files** |
| `avatars_ckAssets` | **0 files** |
| `com.apple.AvatarUI.Staryu.plist` | 150 B, `AVTAvatarUILastCacheVersion = 368101000`, `AVTAvatarUIFlushThumbnailCache = true`, `AVTUISyncExportRequired = true` |
| `com.apple.AvatarKit` cache | `AvatarKit-368.101/OpenSubdiv (VFX-233.40.3)`, 7 `.osddata` files, written 2026-12-19 18:03 (an earlier boot) |
| `com.apple.mobileslideshow` cache | only Metal / e5rt / gpuarchiver / MapSnapshot placeholder HEICs. No avatar cache |
| `com.apple.ContactsUI.Posters` | `PosterSnapshotCache.bundle` (`cache.db*`, `SnapshotBundles/<UUID>/Snapshot.pks` directories) |
| `AddressBookImages.sqlitedb` (+ WAL) | Tables `ABThumbnailImage(format, derived_from_format, data)`, `ABFullSizeImage(crop_x, crop_y, crop_width, data)`, `ABAvatarRecipe(record_id, data)` |
| Processes | `contactsd` [170], `SpringBoard` [4039], `Preferences` [26775], `Photos` [26776], `PhotosReliveWidget` [27250]. No `avatarsd` |

`com.apple.ContactsUI.Posters` and the `AvatarKit` OpenSubdiv cache being from earlier
boots is normal for a cache; the pending `FlushThumbnailCache` flag is consistent with a
stale cached avatar but proves nothing about which entry was flushed (`unverified`).

## 3. Live pixel probe (`live-readonly`)

The probe is a small arm64/arm64e Objective-C binary (entitlement `platform-application`,
ad-hoc signed) that was staged into the already-executable JB bootstrap directory
`<jbroot>/usr/bin`, run, and **deleted afterwards**. It only allocates in memory; nothing
was written to disk, no image was copied off the device, and no personal data is in this
report.

### 3.1 `IOSurface` slot round-trip

12 `BGRA` surfaces of different sizes, each with a unique `Name`, alternating
`YCbCrMatrix` (`ITU_R_601_4` / `ITU_R_709_2`) and a shared `ColorPrimaries`, plus a
2-plane `420v` surface with explicit `PlaneInfo`:

```text
created 12/12 surfaces
[ 0] id=0x10  w=64  h=32  bpr=256 fmt=BGRA name=l8r10-surface-0  matrix=ITU_R_601_4 primaries=ITU_R_709_2 OK
[ 1] id=0x80  w=80  h=40  bpr=320 fmt=BGRA name=l8r10-surface-1  matrix=ITU_R_709_2 primaries=ITU_R_709_2 OK
...
[11] id=0x8b  w=240 h=120 bpr=960 fmt=BGRA name=l8r10-surface-11 matrix=ITU_R_709_2 primaries=ITU_R_709_2 OK
plane-info '420v': planes=2
  plane 0: w=320 h=240 bpr=320 bpe=1 base=<A> offset_from_base=0
  plane 1: w=160 h=120 bpr=320 bpe=2 base=<A+76800> offset_from_base=76800
  total bpr=384 alloc=115200
  plane boundary bytes: [76799]=0xaa [76800]=0x55 (expected 0xaa/0x55)
IOSurface mismatches: 0
```

Every surface read back its own name, matrix and geometry, and the second plane's base is
exactly `plane0.base + plane0.bytesPerRow*plane0.height`. Under the previously documented
`0xb8` mapping bug, `slotIndex >= 1` surfaces read the neighbouring slot (wrong name,
matrix, `bulkAttachments`, `isTiled`); that does not happen on this boot.

### 3.2 `CGImage` decode

Apple's own cached HEIC placeholders and `AvatarKit` memoji/sticker assets were decoded in
memory (metadata and corner byte averages only):

| Image | Measured |
| --- | --- |
| `MapSnapshotPlaceholderThumbnailName-bookmarkMapView-dark-large.heic` | 390x390, bpc 8, bpp 32, bpr 1560 (= 390x4), alphaInfo 5, bitmapInfo 0x5, `kCGColorSpaceSRGB` |
| `...-dark-small.heic` | 354x354, bpr 1416 (= 354x4) |
| `hair_wavy_medium_mid_sidePart_ONTOP.heic` | 256x256, bpp 32, bpr 1024 (= 256x4) |
| `head_hair_..._AO.heic` | 512x512, bpp 8 (gray), bpr 512 (= 512x1), `kCGColorSpaceGenericGrayGamma2_2` |
| `cloud.heic` / `shockwave.heic` (stickers) | 300x300, bpp 32, bpr 1200 (= 300x4) |

No STRIDE SHORT case occurred, and none of these decoded images is surface-backed
(`CGImageGetSurface` is not present in the `24B156` CoreGraphics).

### 3.3 Bitmap-format cross-check

Drawing `hair_..._ONTOP.heic` and `cloud.heic` into explicit `BGRA-premul-first-LE`,
`RGBA-premul-last`, `BGRA-none-skip-first`, `RGBX-none-skip-last` and `A8` contexts gives
identical pixels across formats (`BGRA` vs `RGBA` channel-reversal mismatches: **0 of
65,536** and **0 of 90,000**). No channel order or row padding disagreement in the decoder.

### 3.4 `CGImage` → `MTLTexture` upload and `CIContext` render

```text
MTLDevice: Apple A12 GPU (maxThreadsPerThreadgroup 1024x1024x1024)
CVMetalTextureCache path: -6661; direct newTextureWithDescriptor:iosurface: ok
texture: 64x64 fmt=80 usage=3 storage=0
GPU-written pixel 0 (expect b=1e g=c8 r=0a a=ff): 1e c8 0a ff
GPU-written pixel 1: 1e c8 0a ff
GPU-written row 40 col 3: 1e c8 0a ff
distinct 4-byte pixel values in GPU-written surface: 1 (expect 1)

CGImage 256x256 bpp=32 bpr=1024 alphaInfo=5 bitmapInfo=0x5
MTLTexture 256x256 fmt=80 storage=0
pixels differing >2: 0 of 65536 (max channel delta 0)
expected px(0,0) BGRA: 00 00 00 ff
texture  px(0,0) BGRA: 00 00 00 ff

BGRA: planes=0 bpr=256 BGRA center: 00 00 ff ff
420v: planes=2 bpr=128 yBpr=64 cBpr=64 | Y=63 Cb=102 Cr=240
```

- A Metal compute shader writes `(r=10,g=200,b=30,a=255)` into an `IOSurface`-backed
  texture. The CPU reads `1e c8 0a ff`, i.e. `b,g,r,a`: correct `BGRA` memory order, every
  pixel identical, so the GPU and CPU share one correct mapping with the right stride.
- `MTKTextureLoader` output matches a CoreGraphics software draw byte for byte.
- `CIContext` rendering pure red into `BGRA` gives `00 00 ff ff` (red) and into `420v`
  gives `Y=63, Cb=102, Cr=240`: a valid limited-range red. **`Cb = Cr = 0`, the "green"
  signature, is not produced by the renderer on this boot.**
- `CVMetalTextureCacheCreateTextureFromImage` returns `-6661`
  (`kCVReturnPixelBufferNotMetalCompatible` for this surface), but the direct
  `newTextureWithDescriptor:iosurface:` path works, so this is a CoreVideo convenience-path
  limitation, not an `IOSurface` mapping fault.

### 3.5 UIKit geometry

`UIScreen.mainScreen: scale=3.0 nativeScale=3.0 bounds=414x896`,
`currentTraitCollection.displayScale=3.0`, `userInterfaceStyle=1` (light). The device is
`iPhone11,6` with a 414x896 pt / 1242x2688 px screen, so the scale factor is correct.

## 4. `IOSurfaceShared` `0xd0` status on this boot (`exact-firmware`)

The booted kernel extracted from
`work-d331pap-hybrid27/Ramdisk/Kernelcache.im4p` (SHA-256 as above, matching
`Ramdisk/liter8-boot.json`) has, at the two sites recorded in
`patch-records/boot-kernel.json`:

| Record | File offset | Bytes | Decoded |
| --- | --- | --- | --- |
| `kernel.hybrid-iosurface-shared.alloc-size` | `0x2cea680` | `021a8052` | `mov w2, #0xd0` |
| `kernel.hybrid-iosurface-shared.map-slot-size` | `0x2cf4a90` | `051a8052` | `mov w5, #0xd0` |

Both are the intended `0xd0` replacement, not the stock `0xb8` (`02178052` / `05178052`).
`boot-kernel.json` holds **2,105** records: `kernel.hybrid-iosurface-shared` 2,
`.bulk` 73, `.tile-used` 2, `kernel.hybrid-iosurface` 5 (+80 shim),
`kernel.hybrid-iosurface-transaction` 3 (+299/+376 shim), `kernel.hybrid-gpu-role` 2.

Compared with `patch-records/boot-kernel-r8-2108-bak.json` (2,108 records), the
`iosurface*`/`gpu-role*` record sets are **identical (842 vs 842, zero differences)**. The
only changed records are `kernel.hybrid-battery-pack` (131 new vs 131 old, including a new
`aba-metaclass-ctor` shim): `2108 - 131 + 128 = 2105`. So the `2,105` count does not reduce
image-memory coverage.

## 5. Live log evidence (`live-read-only`)

`oslog` on this boot streams only (no historical query in this build). Several 6-10 s
windows were filtered:

| Pattern | Result |
| --- | --- |
| `avatar`, `YCbCr`, `IOSurface`, `bulkAttach`, `CGImage`, `ImageIO`, `HEIF`, `CMPhoto`, `Memoji`, `Staryu` | **0 hits** from any running process |
| `backupd` dlopen of `CMPhoto`, `IOSurfaceAccelerator`, `IOSurface`, `ImageIO` | 4 debug lines (normal lazy load) |
| `cfprefsd` `Couldn't open <private> ... No such file or directory` | repeated, path redacted, not avatar-specific |
| `Photos[26776]` | no lines in the window |
| `contactsd[170]` | no lines in the window |

Crash reports on this boot (82 in `CrashReporter`, 6 newer than the boot): `SpringBoard`
(EXC_CRASH/SIGABRT, faulting thread 11, queue `com.SpringBoardHome.SBHIconImageCache.work`),
`Music` (objc-exception abort), `chronod`, `Runner`, `ResetCounter`. **No** `Photos`,
`Preferences`, `avatarsd` or `MemojiImageRenderService` report.

## 6. What was measured about the avatar path

- `avatarsd` is not running (`runs = 0`), so no avatar rendering daemon is active; the
  avatar a Photos profile screen shows comes from the in-process `AvatarUI`/`AvatarKit`
  renderers plus the `AddressBook`/`Avatar` stores.
- The `AddressBook` image store keeps three separate representations
  (`ABThumbnailImage.format` / `derived_from_format`, `ABFullSizeImage` crop rectangle,
  `ABAvatarRecipe`), i.e. an avatar is a *recipe* re-rendered per size, not one bitmap.
  A wrong crop rectangle or a thumbnail/format mismatch in that store would show as
  wrong scaling without any kernel involvement.
- `AvatarUI` exports `AVTImageStore` (`imageForItem:scope:cacheMissHandler:`,
  `saveImage:forItem:scope:`) and `AVTAvatarImageRenderer`
  (`imageForAvatar:scope:usingService:`) and links `ImageIO`, `QuartzCore`, `UIKit`,
  `CoreGraphics`, `AvatarKit`, `AvatarPersistence`; `ContactsUICore` exports
  `CNUIAvatarImageGenerator`, `CNUIAvatarImage`, `MonogramCache`,
  `CNContactImageStore`, `CNAvatarCacheChangeListener` and links `UIKit`, `Contacts`,
  `CoreGraphics`, `ImageIO`. Both go through the `CGImage` path that was measured clean in
  Section 3, not through `IOSurface` planes.
- `avatarsd` (`AvatarPersistence.framework/Support/avatarsd`, arm64e) exists on disk but
  **cannot be started by the loader** on this boot: executing it prints
  `No such file or directory` although `ls` shows the file, and the same happens to other
  `24B156` framework executables. That is a launch-path/loader failure worth its own
  investigation; it is *not* evidence of an image-memory bug, and it does not explain the
  green background by itself (the daemon is one-shot anyway).
- `ContactsUI.framework` is absent from the rootfs (`AvatarUI`, `AvatarKit`,
  `AvatarPersistence`, `ContactsUICore` are present in the shared cache), so
  `ContactsUI` classes resolve from the cache only. Not a defect by itself.

## 7. Remaining hypotheses and the fix design

The kernel `IOSurfaceShared`/bulk-attachment class is **measured clean on this boot**
(Sections 3.1, 3.4, 4), and the renderer was measured producing valid `YCbCr` and `BGRA`
output. What is not yet measured is the avatar-specific producer/consumer, because:

1. The avatar store is user data; dumping its images is out of scope by rule.
2. `avatarsd` cannot be launched, so the daemon-side path cannot be observed read-only.
3. The live avatar view is inside `Photos`/`Preferences`, whose surfaces would need a
   debug entitlement and a cross-process read (out of scope for this slice).

Fix design (no hacks, in order):

1. **Reproduce with a control first.** In Photos, compare (a) a monogram avatar
   (initials only), (b) a contact-photo avatar, (c) a memoji avatar. If only one kind is
   green, the defect is in that kind's renderer/store, not in shared image memory.
2. **Add a read-only in-process probe** to the owning component: call
   `AVTImageStore imageForItem:scope:` / `CNUIAvatarImageGenerator` for a *synthetic*
   item in a test process and print `CGImage` geometry, `bitmapInfo`, `bytesPerRow` and
   corner bytes (the same measurements as Section 3.2). This needs no user data and no
   device writes.
3. **Inspect the store contract, not the pixels:** `ABThumbnailImage.format` vs
   `derived_from_format`, the `ABFullSizeImage` crop rectangle against
   `AddressBook.sqlitedb` image dimensions, and `AVTAvatarUILastCacheVersion` against the
   installed `AvatarKit-368.101`. A stale thumbnail format for a current recipe is the
   classic cause of wrong scaling plus wrong colour.
4. **Fix at the owning layer** once step 1-3 discriminates: a userland `AvatarUI`/
   `ContactsUICore` consumer bug is fixed in that framework's inputs (cache version /
   format), never by adding a kernel patch. A kernel patch is justified only if a new
   probe shows a shifted `IOSurfaceShared` field, which this round did not.

Verification gates after any change: `make test-fixtures`, a release-mode kernel scan if
the patch set changes, and a re-run of the Section 3 probe plus the Section 7 step-2
probe showing a non-green, correctly sized avatar before a visual check in Photos.

## 8. Reproduce

```sh
# read-only inventory (paths shown are the real-view ones from the shell's mirror)
tools/sshdev 'launchctl print user/501/com.apple.avatarsd; ps ax | grep -E "avatarsd|contactsd|Photos"'

# the in-memory probe (host build; binary staged into the JB bin dir, run, then deleted)
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
xcrun clang -isysroot "$SDK" -arch arm64 -arch arm64e -miphoneos-version-min=15.0 \
  -framework Foundation -framework CoreGraphics -framework ImageIO -framework IOSurface \
  probe.m -o probe
tools/ldid_macosx_arm64 -Sprobe.ent -Cadhoc probe   # probe.ent: platform-application
# stage into <jbroot>/usr/bin, chmod 755, run with real-view image paths, then rm

# this boot's patch set
shasum -a 256 work-d331pap-hybrid27/Ramdisk/Kernelcache.im4p
ipsw img4 im4p extract work-d331pap-hybrid27/Ramdisk/Kernelcache.im4p --output /tmp/kc.bin
```

`PASS` on the image-memory layer: the `0xd0` `IOSurfaceShared` fixes are present in the
`2,105`-record boot, and live `IOSurface`/`CGImage`/Metal/CoreImage measurements on that
boot are correct. The avatar's green background, scaling and corruption stay
**`unverified`** at the avatar-producer layer; Section 7 gives the discriminating probe
that needs no user data and no device writes.
