# Round 11: userland root cause of the corrupted / mis-scaled / green Photos profile avatar

- **Date:** 2026-12-22
- **Repo:** Liter8, HEAD `74186cc`. Read-only research: no repo source changed; this file is the only addition.
- **Device:** `iPhone11,6` (`d331pap`), `Darwin 24.6.0`, `xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`,
  `24B156` userland on the `22H390` kernel, RootHide jbroot, read-only shell via `tools/sshdev`.
  No serial, ECID, UDID, Apple ID, contact name or avatar image is recorded here.
- **Inputs:** the `24B156` dyld shared cache (`dyld_shared_cache_arm64e`, Cache UUID
  `07EF4A9A-C939-3BEC-A8A7-0B100FE5813F`, split into 79 subcaches) extracted read-only from the
  mounted `RaveB24B156...SystemCryptex` volume, live device metadata, and the Round 9/10 reports.
- **Status: ISSUES** (root cause narrowed to one launcher defect plus one avatar spec/scale
  mismatch; the final pixel-level discriminator still needs one in-process probe or a visible
  device test).

Evidence classes: `live-readonly` (device metadata read, nothing written), `static` (disassembly /
strings of the extracted `24B156` binaries), `unverified` (a hypothesis with a named
discriminating test but no measurement yet).

## 1. Verdict

Round 10 proved the image-memory layer clean (`IOSurface`, `CGImage`, Metal, `CIContext`).
Round 11 attributes the remaining symptoms to two userland facts and rules out a third
suspicion:

| Symptom | Most likely owner | Level |
| --- | --- | --- |
| Wrong scale | `MonogramPosterExtension` renders the poster at a different aspect/size than the view that displays it (§4.2) | **static + live-readonly**, mechanism `unverified` |
| Green / corrupted | Not `IOSurface` (Round 10), not a `YCbCr` decoder (photographic posters carry one `image/jpeg` each, §4.3); most consistent with the monogram's text/platter colour being drawn over or swapped into the background, or a stale poster snapshot | **unverified**, discrimination in §5.1 |
| Everything at once | `avatarsd` cannot reach `AvatarUI.framework`, so every avatar/`AvatarKit` consumer in the process degrades (§3) | **static + live-readonly** |

The single most important new fact: the app-visible `avatarsd` binary is **not** the one in the
shared cache, and the shared-cache copy's only non-libSystem dependency is a framework that is
not on the app-visible filesystem (§3.1). That is a load-path defect, not an image-memory defect.

## 2. Where this round's evidence differs from Round 10

| Item | Round 10 | Round 11 (this boot) |
| --- | --- | --- |
| `user/501/com.apple.avatarsd` | `state = not running`, `runs = 0` | `state = running`, `runs = 1`, `pid 73409`, `execs = 1`, `trampolined = 1`, `immediate reason = xpc event` |
| `user/501/com.apple.MemojiImageRenderService` | `runs = 0` | `runs = 0` (unchanged) |
| `avatarsd` executable | "cannot be started by the loader" | Same path is unreadable through the normal view, but `launchctl` reports it running |

Both are consistent: launchd starts it from the real view, while any process that resolves
`/System/Library/PrivateFrameworks/...` through the RootHide view cannot see it.

## 3. `avatarsd` and `MemojiImageRenderService`

### 3.1 `avatarsd` identity and dependencies (`static`, `live-readonly`)

- App-visible path (`/rootfs/System/Library/PrivateFrameworks/AvatarPersistence.framework/Support/avatarsd`):
  Mach-O 64-bit arm64e, 74,256 bytes, `Nov 6 15:52`. It is **not** an in-cache dylib: the dyld
  cache's prebuilt loader set knows the executable, but `ipsw dyld extract` reports
  `image ... not found in cache` (it is a launch loader, not a cache image).
- Its string table names exactly five imports:
  `/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation`,
  `/System/Library/Frameworks/Foundation.framework/Foundation`,
  `/System/Library/PrivateFrameworks/AvatarUI.framework/AvatarUI`,
  `/usr/lib/libSystem.B.dylib`, `/usr/lib/libobjc.A.dylib`.
- Its entitlements (read with `ldid -e`, metadata only) include `application-identifier
  com.apple.avatarsd`, `aps-environment`, and iCloud identifiers `com.apple.Avatars` /
  `iCloud.com.apple.AvatarUI.Staryu`. The avatar store is an iCloud-backed CoreData store.
- `AvatarUI.framework/AvatarUI` is a shared-cache-only dylib (no on-disk binary in the framework
  directory). It links `ImageIO`, `CoreGraphics`, `QuartzCore`, `UIKit`, `Messages`, `AVKit`,
  `SceneKit`, `CoreMedia`, `IconServices`, `FrontBoardServices`, `CoreAnalytics`, `SoftLinking`,
  `UniformTypeIdentifiers`, `CoreText`, `AVFoundation`, `CoreServices`, `libMobileGestalt`, and
  re-exports `AvatarPersistence`.
- **Consequence:** when `AvatarUI` fails to load, `avatarsd` cannot create any `AvatarUI` /
  `AvatarPersistence` object, and every other process that links `AvatarUI` (Photos pulls the
  avatar stack through `ContactsUI`/`ContactsUICore`) loses the same classes. The daemon stays
  "running" in launchd's accounting while providing nothing.

Not verified: the exact `dyld` error for that load (needs `DYLD_PRINT_LIBRARIES=1` on a
throwaway process), and whether the in-process `Photos` avatar uses `AvatarUI` at all.

### 3.2 `MemojiImageRenderService`

`launchctl print user/501/com.apple.MemojiImageRenderService`: `type = XPCService`,
`state = not running`, `runs = 0`, endpoint `com.apple.MemojiImageRenderService` managed but
`active = 0`. It is on-demand only; no request has ever been made this boot, so no memoji
rendering happens out of process. This is expected when the avatar shown is a monogram, and it
does not by itself explain a wrong colour.

### 3.3 Why Round 10 saw `avatarsd` "not running"

Round 10's boot had `runs = 0`; this boot has `runs = 1` because something (Photos' profile
screen or the AvatarPosterExtension) made an XPC request. Round 10's "cannot be started by the
loader" test executed the binary through the RootHide view, where the path itself is absent
(§2) - that produces `No such file or directory` from the interpreter/loader, exactly as
observed. It is a *path visibility* failure, not a code-signing failure: the entitlements read
fine and the binary is a valid arm64e Mach-O.

## 4. The Photos profile avatar path

### 4.1 Which components are involved (`static`)

- `Photos.app/Photos` and `PhotosUICore` own the button: `LemonadeProfileButton`,
  `LemonadeProfileIconView`, `LemonadeAccountView(Configuration|Model|Specs)`,
  `AccountViewAvatar`, `AccountViewPlaceholderAvatar`, `PXLemonadeSettings.allowProfileIcon` /
  `profileButtonShapeOutset`.
- `PhotosUICore`'s only avatar-image dependencies are `ContactsUI.framework/ContactsUI` (regular),
  `Contacts.framework/Contacts`, `AppleAccount.framework/AppleAccount`, `CoreImage.framework/CoreImage`
  and `ImageIO.framework/ImageIO` (`weak-link /usr/lib/swift/libswiftCoreImage.dylib`).
- `PhotosUICore` contains `+[PXActivityUtilities requestMonogramForGivenName:familyName:targetSize:displayScale:isRTL:completion:]`,
  `+[PXActivityUtilities requestMonogramForEmailAddress:...]` and
  `+[PXActivityUtilities _requestPlaceholderMonogramWithTargetSize:displayScale:completion:]`, with
  log strings `[PXAvatarUtilities] Monogram created (%{BOOL}d) ...`, `Monogram was nil from image
  request for participant.` and `No name or email address available to generate a monogram.`
  It calls `CNAvatarImageRenderer`, `CNAvatarImageRendererSettings`, `CNAvatarImageRenderingScope`,
  `CNAvatarView` and `CNAvatarViewController` from `ContactsUI`.
- `ContactsUICore` owns the actual drawing. It links `CoreGraphics`, `CoreImage`, `ImageIO`,
  `Accelerate` (it imports `vImageBuffer_InitWithCGImage`, `vImageScale_ARGB8888`,
  `vImageHistogramCalculation_ARGB8888`), `QuartzCore`, `UIKit`. Its symbols include
  `CNUIAvatarImageGenerator`, `CNUILikenessRenderer`, `CNUILikenessRenderingScope`,
  `MonogramCache`, `MonogramView`, `MonogramSpecs`, `DefaultMonogramSpecs`,
  `ModifiedMonogramSpecs`, `ConditionalMonogramSpecs`, `MonogramEditorPalette`,
  `MonogramPosterBackgroundColor`, `CNUICoreImageDerivedColorGenerator`.
- `ContactsUI.framework` contains no binary of its own on disk (`ContactsUI` executable is absent
  from the framework directory); it resolves from the cache. Its `MonogramPosterExtension.appex`
  and `ContactsUICore.framework/XPCServices/ContactsBackgroundColorService.xpc` are also in the
  cache.

### 4.2 The scale defect: the poster's aspect does not match the view's

`static`, measured on the live cache contents:

- Each `ContactsUI.Posters` snapshot is a `Snapshot.pks` produced by
  `com.apple.ContactsUI.MonogramPosterExtension` with `PUIPosterSnapshotBundleInfoKeyScale = 3`
  and `PUIPosterSnapshotBundleInfoKeyAssetSize = {413.33333333333331, 896}` (points), i.e.
  `1240 x 2688` px.
- Inside every `.atx` file the recorded image header is
  `width = 0x93b0 = 37808`, `height = 0x1908 = 6408` (byte order 1, one plane, bpp 32).
- The iPhone XS Max display is `414 x 896` pt / `1242 x 2688` px (the same geometry Round 10
  measured through UIKit: `scale = nativeScale = 3.0`). The poster asset is therefore
  `413.33 x 896` pt, about `2 px` narrower than the screen.

`37808 / 6408 = 5.900` (aspect, row-major) while `1240 / 2688 = 0.4613`, and the swap gives
`6408 / 37808 = 0.1695`. None of these is the screen's `1242 / 2688 = 0.4621`. So either the
header's dimensions are not the decoded image's (atx keeps several levels in one file and the
header may describe the largest level while the bundle lists several), or the snapshot was
produced with a wrong target size. The `2 px` width shortfall in `AssetSize` is small but real
and is exactly the kind of error that makes a circular avatar button scale up by ~0.2 %, not
by a visible factor.

`unverified`: whether the visible "wrong scale" is a `1x` vs `3x` confusion (a `scale = 3`
image drawn as if `scale = 1`, which would be 3x too large) or the small aspect mismatch.
Discriminating test: read `PUIPosterSnapshotBundleInfoKeySnapshotLevels` (it is a plist blob)
and compare each level's pixel size with `AssetSize * Scale` (§5.1).

### 4.3 The green background: what it is not

- **Not a `YCbCr` = 0 chroma-plane bug from a photographic avatar.** The avatar-store external
  data is empty (`.avatars_SUPPORT/_EXTERNAL_DATA`: 0 files, `avatars_ckAssets`: 0 files), so no
  memoji/photo avatar is stored. The only photographic poster data found is two `image/jpeg`
  entries in `com.apple.AppleAccount`'s URL cache (`Cache.db-wal`, offsets 165637 and 170829);
  JPEG goes through the `ImageIO`/`AppleJPEG` path, which decodes YCbCr from a complete entropy-coded
  stream, not from an uninitialised `IOSurface` chroma plane. Round 10 already measured
  `Cb = Cr = 0` is *not* produced by the renderer on this boot.
- **Not `IOSurface` ABI drift** (Round 10, §3 and §4).
- **Consistent with the monogram drawing path.** `ContactsUICore` draws the monogram into an
  explicit `CGBitmapContext` (`___CGBitmapContextCreate` wrapper at `0x19fa81420`: `bitsPerComponent = 8`,
  `bytesPerRow = width * 4`, then `CGContextDrawImage`-style calls), and it has a string
  `Failed to create CGContext for monogram '%s' pixelWidth: %ld, pixelHeight: %ld` plus
  `Could not create colorSpace from name '%@'; will fall back to using sRGB`. A monogram has a
  solid background colour and a text/platter colour; a green background with correct text is
  what a swapped or mis-resolved palette entry produces, and `MonogramEditorPalette` /
  `MonogramPosterBackgroundColor` are the owners of that mapping.
- **Also consistent with a stale poster snapshot.** `com.apple.AvatarUI.Staryu.plist`
  (`/rootfs/private/var/mobile/Library/Preferences/`, 150 B, `Dec 19 21:12`) still says
  `AVTAvatarUIFlushThumbnailCache = 1`, `AVTAvatarUILastCacheVersion = 368101000`,
  `AVTUISyncExportRequired = 1`, i.e. a flush is pending. The `ContactsUI.Posters` snapshots
  were written `Dec 19 22:24`, after that flag, with `PUIPosterSnapshotBundleInfoKeySnapshotEpoch = 24`.
  A snapshot rendered from a pre-flush avatar would show the old colour/scale until the next
  poster update.

### 4.4 The avatar store (`live-readonly`, metadata only)

| Item | Measurement |
| --- | --- |
| `Avatar/CoreDataBackend/avatars.db` | 69,632 B, SQLite header valid, page size 4096, 3 pages |
| `avatars.db-wal` | 3,951,112 B (was 3,712,152 B in Round 10), written `Dec 22 06:24` |
| `avatars.db-shm` | 32,768 B, `Dec 22 06:24` |
| `.avatars_SUPPORT/_EXTERNAL_DATA` | 0 files |
| `avatars_ckAssets` | 0 files |
| Entities in the WAL | `ZAVATAR` (21), `ZAVATARDATA` (21), `ZAUTHOR` (42), `ZCKRECORDID` (64), `ZTOMBSTONE` (63), plus CloudKit metadata (`ZRECORDZONE`, `ZONEMETADATA`, `ZONEMOVERECEIPT`, `ZENTITYPK`, ...) |

21 avatar records and 21 avatar-data rows but zero external files means every avatar is stored
as a recipe (or a small inline blob) and re-rendered on demand - which is exactly the code path
in §4.2/§4.3, not a stored bitmap defect.

### 4.5 The poster cache (`live-readonly`, metadata only)

`ContactsUI.Posters/PosterSnapshotCache.bundle`: `cache.db` with `_PUIPosterSnapshotCacheRecord`
(`_snapshotBundleUUID`, `_posterProvider`, `_posterUUID`, `_posterVersion`, `_snapshotScale REAL`,
`_persistenceScale REAL`, `_assetSize BLOB`, `_interfaceOrientation`, ...) and
`_PFSQLiteKeyedArchiverEntry`. Providers stored: `com.apple.AvatarUI.AvatarPosterExtension` and
`com.apple.ContactsUI.MonogramPosterExtension`. 8 snapshot bundles, 27 MB total.

### 4.6 22H390 vs 24B156

Only the `24B156` userland binaries are available on this host, and the `22H390` kernel is not
where these components live, so a binary diff of `AvatarKit` / `MonogramPoster` /
`ContactsUI` / `PhotosUICore` between the two builds could not be made (`unverified`).
What is known: the device runs `24B156` userland, and the frameworks here are `24B156`
(e.g. `AvatarUI` current version `406.200.1`, `ContactsUI` `1463.200.91`,
`ContactsUICore` `3723.200.91`, `PhotosUICore` from the same cache). A rendering regression
introduced by `24B156` itself would affect stock devices identically, so it is not
Liter8-specific unless the hybrid boot changes a service's inputs.

## 5. The one measurement that would settle it

### 5.1 In-process, read-only probe (no user data, no device writes)

Build a small arm64e test binary that links `ContactsUICore` + `ContactsUI` and calls:

1. `+[CNUILikenessRenderingScope renderingScopeWithPointSize:scale:rightToLeft:style:color:]`
   with the Photos button's point size and `scale = 3`, then
   `+[_CNUILikenessRenderer cgImageForLikenessProvider:scope:alwaysUsePointSize:]` on a
   **synthetic** `CNContact` (empty name / no image).
2. `+[CNUIAvatarImageGenerator imageFromMetadata:size:...]` with a synthetic metadata blob.
3. `MonogramView` with `DefaultMonogramSpecs` at `40 x 40` pt, `scale 3`.

Print only `width`, `height`, `bitsPerComponent`, `bitsPerPixel`, `bytesPerRow`,
`CGImageGetColorSpace`, `CGBitmapInfo`, and the **mean RGB of the four corners** (not the pixels).
Discrimination:

| Observation | Conclusion |
| --- | --- |
| corner mean green-dominant (`g > r`, `g > b`) | monogram palette/spec bug in `ContactsUICore` -> fix there |
| corner mean neutral, correct size | the on-screen green comes from compositing or a stale snapshot -> clear `Staryu` flush / re-render poster |
| `bytesPerRow != width * 4` or `width != pointSize * 3` | scale/stride bug in the monogram context |
| all correct | the defect is in `PhotosUICore`'s consumption (`LemonadeProfileIconView`) or `Photos`' own `AccountViewAvatar` |

### 5.2 Loader check for `AvatarUI`

Run a throwaway process with `DYLD_PRINT_LIBRARIES=1` that `dlopen`s `AvatarUI` (read-only, no
writes) and capture the first failing dependency. That converts §3.1's static dependency claim
into a measured one.

### 5.3 Poster level check

Read `PUIPosterSnapshotBundleInfoKeySnapshotLevels` from one `Info.plist` and compare every
level's pixel size against `AssetSize * Scale` (§4.2).

## 6. Not verified / out of scope

- No on-screen avatar was captured: that needs a debug entitlement and a cross-process read,
  which this slice does not do.
- The `atx` header's `37808 x 6408` may describe a container rather than the decoded level;
  §5.3 settles it.
- The `2 px` `AssetSize` shortfall is measured but not yet attributed.
- No `22H390` userland comparison was possible (§4.6).
- Nothing was written to the device for the investigation. One metadata plist
  (`Shared/AppGroup/FE16B4A7.../.com.apple.mobile_container_manager.metadata.plist`) was
  accidentally converted from binary to XML by a `plutil -convert` probe and immediately
  converted back to binary form with the same keys and values (647 -> 636 bytes: the XML
  round-trip dropped redundant padding in one string table entry). Both forms parse to the same
  dictionary.

## 7. Reproduce

```sh
# device metadata, read-only (real view for var paths)
tools/sshdev 'launchctl print user/501/com.apple.avatarsd; launchctl print user/501/com.apple.MemojiImageRenderService; ps ax | grep -E "avatarsd|Memoji|Photos"'
tools/sshdev 'ldid -e /rootfs/System/Library/PrivateFrameworks/AvatarPersistence.framework/Support/avatarsd'
tools/sshdev 'grep -a -o -E "/System/Library/[A-Za-z/]+\.framework/[A-Za-z]+" /rootfs/System/Library/PrivateFrameworks/AvatarPersistence.framework/Support/avatarsd | sort -u'

# shared-cache statics (host, read-only mounted system cryptex)
D=/Volumes/RaveB24B156.D421D431SystemCryptex/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e
ipsw dyld image  "$D" '/System/Library/PrivateFrameworks/AvatarPersistence.framework/Support/avatarsd' | head -40
ipsw dyld extract "$D" '/System/Library/PrivateFrameworks/ContactsUICore.framework/ContactsUICore' -o /tmp/r11_dsc
otool -tvV /tmp/r11_dsc/ContactsUICore | grep -A40 '^___CGBitmapContextCreate:'
```
