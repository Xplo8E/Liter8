# Round 9: Photos profile avatar corrupted, wrongly scaled, green background

- **Date:** 2026-12-21
- **Repo:** Liter8, `main`, HEAD `289f2d7`. Read-only research: no code changed.
- **Device:** `iPhone11,6` (`d331pap`), Darwin 24.6.0, iOS 27.2.1 (`24B156`) userland on
  `22H390` kernel (`xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`), RootHide jbroot,
  read-only SSH shell via `tools/sshdev`. Nothing was written, restarted or rebooted.
- **Scope:** where the avatar image comes from, why it can be green / corrupt / mis-scaled,
  what the current kernel patch set already fixes, and what real logs and binaries say.

## 1. Verdict

**PASS on the deployed kernel state; the avatar's three defects are not yet
individually proven.** The two proven Hybrid27 image-memory bugs are **already patched
in the kernel this device is booted from**, and the next suspect (GPU role) is also
fixed and observably working. Two remaining suspects stay open and need one live
measurement each (Section 7). Nothing was found that justifies a code change now.

Evidence levels, kept separate on purpose:

| Claim | Level |
| --- | --- |
| `IOSurfaceShared` slot stride is `0xd0` in the deployed kernel (alloc **and** map) | **Verified** (deployed image + patch records) |
| GPU role `UserInteractives` (6) is accepted on this boot | **Verified** (live unified log) |
| No `Photos`/`Preferences`/`avatarsd` crash or YCbCr/IOSurface error on this boot | **Verified** (21 crash reports, unified log) |
| Green = YCbCr/bulk-attachment/pixel-format mismatch | **Mechanism verified earlier**, avatar instance unverified |
| Corrupt pixels = stride/plane mismatch | **Mechanism verified earlier**, avatar instance unverified |
| Wrong scale = plane dimensions / content scale | **Unverified** |
| `(IOSurface) buffer->fClientTask ... not found` spam is harmless | **Unverified** (it comes from a message the patched kernel does not even contain) |

## 2. What already fixes the image-memory class on this device

The deployed boot kernel is `work-d331pap-hybrid27/Ramdisk/Kernelcache.im4p` (booted
2026-12-21 06:10:17). Extracting it with `ipsw img4 im4p extract` gives a 58,114,048-byte
kernelcache whose bytes at the two `IOSurfaceShared` sites are:

| Site | Deployed kernel | `24B156` `kc24.bin` | Meaning |
| --- | --- | --- | --- |
| `alloc_shared_pair` (`fo 0x2cea680`) | `0x52801a02` | `mov w2, #0xd0` | slot allocated at 208 B |
| `map_shared_pair` (`fo 0x2cf4a90`) | `0x52801a05` | `mov w5, #0xd0` | userland mapping stride 208 B |

`patch-records/boot-kernel.json` (2,108 records, this boot) contains the matching IDs
`kernel.hybrid-iosurface-shared.alloc-size` and
`kernel.hybrid-iosurface-shared.map-slot-size`, plus all 73 `bulk.*` and 2 `tile-used.*`
field shifts and the `kernel.hybrid-gpu-role.*` pair. Earlier rounds proved the failure
mode when the map stride stays `0xb8`: every `IOSurface` with `slotIndex >= 1` gets a
userland `shared` pointer shifted back by `-0x18 * slotIndex`, corrupting `isTiled`
(`+0x14`), `allowsPixelSizeCasting` (`+0x2c`), `bulkAttachments` (`+0x34`) and
`YCbCrMatrixIndex` (`+0x6e`). Those three corrupted fields map exactly onto the three
reported avatar symptoms (Section 3), which is why this class is the prime suspect even
though it is now patched.

## 3. Where the avatar comes from, and what each symptom would mean

| Layer | Component (present on the device, `24B156`) |
| --- | --- |
| Avatar record store | `avatarsd` (`AvatarPersistence.framework/Support/avatarsd`), CoreData at `/var/mobile/Library/Avatar/CoreDataBackend/avatars.db` (`-wal` 3.7 MB) |
| Avatar image rendering | `AvatarKit.framework` (memoji, `default.metallib` 19 MB), `AvatarUI.framework` (`AVTAvatarImageRenderer`, `AVTAvatarRemoteImageRenderer`, `AVTImageStore`, `AVTHEIFImageEncoder` / `AVTHEICImageIOImageEncoder` / `AVTATXImageIOImageEncoder` / `AVTJPEGImageEncoder`, `AVTUIEnvironment`) |
| Avatar → view / color | `ContactsUICore.framework` (`CNAvatarView`, `CNUIAvatarImageGenerator`, `CNUIAvatarLayoutManager`, `MonogramView`), `ContactsUI.framework` (`AvatarViewSnapshotter`), `ContactsBackgroundColorService.xpc` |
| Final pixels on screen | `IOSurface` (planes, `YCbCrMatrix#`, `BorderFillRedY/GreenCb/BlueCr`, `AlphaChannelMode`) -> `CoreImage` / `Metal` / `AGXMetalA12` -> `QuartzCore` / `backboardd` |

Each symptom has one classic mechanism:

1. **Green background.** `YCbCr = (0, 0, 0)` is not black in RGB; it converts to a dark
   green (`(0, 135, 0)` was measured). It appears when the chroma plane is uninitialized,
   has the wrong stride/offset/pixel format, or when `bulkAttachments` (`CleanAperture`,
   `YCbCrMatrix`, `ColorPrimaries`, `TransferFunction`) is read from the wrong offset. A
   channel swap (BGRA vs RGBA) or a missing alpha/premultiplication produces a similar
   tint but not this exact green.
2. **Corrupted pixels.** `bytesPerRow` / `bytesPerElement` / plane offset / tiled layout
   disagreement between the producer and consumer of the `IOSurface`.
3. **Wrong scale.** Plane width/height, `CleanAperture`, aspect ratio, `contentScale`
   (retina factor) or the plane `IOSurfaceGetBytesPerRowOfPlane` differ from what the
   renderer assumed.

## 4. Live evidence on the current boot (read-only)

### 4.1 GPU role path works now

`KernelHybridGPURoleResolver` (`kernel.hybrid-gpu-role.accept-compare/-branch`, in the
boot records) widens `setpriority` role acceptance from `{1,2}` to `0...7`. Current boot
log:

```text
2026-12-21 07:18:08.714 Df runningboardd [...] 86974 Set Darwin GPU to "UserInteractives" (6)
... 9 successes ...
2026-12-21 07:18:10.074 Df runningboardd [...] 86976 Set Darwin GPU to "Denys" (2)
```

`Error setting Darwin GPU ...` count on this boot: **0** (Round 8 tallied 948 `EINVAL`
for `Backgrounds`, 468 for `UserInteractiveFocals`, 301 for `UserInteractives`). No
`kIOGPUCommandBufferCallbackErrorBackgroundExecutionNotPermitted` record exists this
boot either.

### 4.2 No avatar/image errors this boot

Unified log (`/private/var/db/diagnostics`, current boot 06:10:17 -> 10:02):

| Pattern | Count | Note |
| --- | --- | --- |
| `YCbCr` | 5 | all `AppleAVE2` video-encoder `YCbCrMatrix 6`, unrelated |
| `CMPhoto`, `HEIF`, `VImage`, `CVPixelBuffer`, `CoreImage` | 0 | |
| `AppleJPEGDriver` | 52 | normal `newUserClient` / `clientClosedGated` pairs |
| `(IOSurface) ... buffer->fClientTask = 0x0 not found` | 3,344,117 | see 4.4 |
| `(IOSurface) IOSurfaceSharedEventAddEventListener failed: 10000003` | 6 | `duetexpertd` only |
| `AvatarView` / `AvatarContactStoreCache` errors | several | `No avatarRecipeData on ContactID`, `Failed to fetch updated contact` in `NotificationCenter`/`usernoted` |
| `contactsd` migration errors | 3 | `imagent`: `Migration service failed database preparation`, `Skipping XPC store fallback` |

### 4.3 Avatar services and storage

- `launchctl print user/501/com.apple.avatarsd`: `state = not running`, `runs = 0`,
  `last exit code = (never exited)`. `ps` finds no `avatarsd`; the boot log names
  `user/501/com.apple.avatarsd [3605]` as a one-shot post-install activity.
- `/var/mobile/Library/Avatar/CoreDataBackend/`: `avatars.db` 69,632 B,
  `avatars.db-wal` 3,712,152 B, `.avatars_SUPPORT/_EXTERNAL_DATA` **0 files**.
- `com.apple.AvatarUI.Staryu.plist`: `AVTAvatarUIFlushThumbnailCache = true`,
  `AVTUISyncExportRequired = true`, `AVTAvatarUILastCacheVersion = 368101000`. A pending
  flush request is consistent with a broken/stale cached avatar image, but nothing on
  disk proves which cache entry was flushed.
- `AvatarKit` OpenSubdiv cache (`AvatarKit-368.101`, ~30 `.osddata` files) was written
  2026-12-19 18:03, i.e. by an earlier boot.

### 4.4 The `IOSurface` error spam is not a patch regression

`grep fClientTask` in the deployed kernelcache: **absent**. In `kc24.bin`:
`SID: 0x%X task: %p buffer: %p  buffer->fClientTask = %p not found`. The patched
`22H390` kernel does not contain that string, so these lines come from a 24B156 kernel
path that is not running, or from a process whose IOSurface client lookup fails
harmlessly. They cannot be attributed to the Hybrid27 patch set without a live capture
and must not be "fixed" by guessing.

### 4.5 Crash reports (21 on this boot, `4E484F96`)

`Discord` 4, `LocalAuthenticationUIService` 5, `cameracaptured` 2, `l8_init_probe` 3,
`l8_ext_probe` 3, `WidgetRenderer_Default`, `chronod`, `coreauthd`, `mediaanalysisd` 1
each (per `ROUND9_XRASH_AND_CRASHES.md`). No `Photos`, `Preferences`, `avatarsd` or
`MemojiImageRenderService` report. The last Photos report is 2026-12-19 17:39:23
(the Round 6 `IOGPUMetalTexture.cold.4` abort, before the stride fix).

## 5. Static inspection (no fixed offsets assumed)

- `22H390` (`kernelcache.release.iPhone11,2_4_6`) and `24B156` (`kc24.bin`) kernels both
  export `IOSurfaceBytesPerRow`, `IOSurfacePlaneWidth/Height/BytesPerRow/Base/Offset`.
  No plane-layout ABI string differs, so there is no evidence of a *kernel*
  plane-metadata layout change.
- `24B156` `IOSurface.framework` (extracted from the A12e `Cryptex1,SystemOS` DSC)
  exposes `IOSurfacePlaneInfo`, `IOSurfacePlaneBytesPerElement`, `IOSurfaceSubsampling`,
  `YCbCrMatrix#`, `BorderFillRedY/GreenCb/BlueCr`, `AlphaChannelMode`,
  `PremultipliedAlpha`, `StraightAlpha`. These are userland property names, so a
  mismatch here is a *userland* ABI question (plane dictionary keys), not a kernel one.
- `ContactsUICore` exports the avatar pipeline classes listed in Section 3;
  `AvatarUI`'s encoders are `AVTHEIFImageEncoder`, `AVTHEICImageIOImageEncoder`,
  `AVTATXImageIOImageEncoder`, `AVTJPEGImageEncoder`, `AVTPNGImageEncoder` -- i.e. the
  avatar bitmap passes through ImageIO/HEIF/ATX before display, exactly the path that
  reads `bulkAttachments` and `YCbCrMatrix`.
- `l8hybrid27.c` (2,157 lines) contains no IOSurface, ImageIO, CoreImage or AGX hook;
  it only interposes at the libc/launchd boundary. The avatar defects are therefore not
  tunable from it (correctly: they belong to kernel ABI or Apple frameworks).

## 6. What could not be verified here

1. **No avatar-specific log line.** `Photos`, `Preferences` and `avatarsd` produced no
   error records this boot; `AvatarView` messages are privacy-redacted
   (`<private>`), so the actual contact/recipe is not visible.
2. **No live pixel capture.** Dumping a running `Photos` avatar `IOSurface` needs a
   debug entitlement and a write to the device; both are out of scope for this slice.
3. **Log store copy.** `log show -D` on a *copy* of the `Persist` directory fails
   ("corrupt or incomplete"); reading the store in place works. All log evidence above
   was read in place, read-only.
4. **`Preferences` reports this boot** are a different bug (`LocalAuthenticationUIService`
   SIGSEGV in `l8_unmanaged_initWithDataError`, and `0x8BADF00D` watchdogs), already
   tracked by `ROUND9_XRASH_AND_CRASHES.md`; they are not avatar rendering failures.

## 7. Proper long-term fix design (no workarounds)

Do not patch anything until one of the two open measurements below discriminates.

### Step 1 (cheapest): read-only avatar pixel probe

A signed, debug-only probe (same `/var/tmp` pattern as the earlier `r6_*` probes,
deleted afterwards) that:

1. Loads the avatar `CGImage` the way `ContactsUICore` does (`CNUIAvatarImageGenerator`
   or `AVTImageStore` fetch for the *local* contact record) and prints only
   `width`, `height`, `bitsPerComponent`, `bitsPerPixel`, `bytesPerRow`,
   `CGImageGetColorSpace`, `CGBitmapInfo` (alpha/premultiplied/byte order), and a
   **histogram** of the corner 8x8 pixels (no pixels are copied off the device).
2. If the image is IOSurface/CVPixelBuffer-backed: prints plane count, per-plane
   `width`, `height`, `bytesPerRow`, `bytesPerElement`, `pixelFormat` fourcc, and
   `IOSurfaceGetYCbCrMatrix`, `CleanAperture`.

Discrimination table:

| Observation | Conclusion |
| --- | --- |
| corner pixels `(0,135,0)`-like, `YCbCrMatrix = 0`, chroma plane all zero | green = YCbCr/plane-format bug (kernel bulk-attachment or ImageIO path) |
| `bytesPerRow != width * bytesPerPixel` or plane offset mismatch | corrupt pixels = stride/plane layout bug |
| correct pixels, wrong `width`/`height` vs the view's `contentScale` | wrong scale = userland contentScale/clean aperture, not kernel |
| pixels and geometry correct | defect is in compositing (`QuartzCore`/`AGX`), not in the avatar producer |

### Step 2: only if Step 1 points at the kernel

Add a semantic resolver next to the existing hybrid ones
(`Sources/Liter8Core/Resolvers/Kernel/`), with `PatchRecord`s, uniqueness checks and
fail-closed pre-images, never a fixed offset:

- `KernelHybridIOSurfaceSharedResolver` already covers the `IOSurfaceShared` field set;
  extend it only if Step 1 shows a *new* shifted field (for example `BorderFill*` at a
  different offset), discovered by scanning `com.apple.iokit.IOSurface.__TEXT_EXEC` for
  the PAC-authenticated `ldr xN, [xM, #0x178]` + `movk #0xa39b` access pattern.
- A plane-metadata resolver would be justified only if Step 1 shows a kernel-read plane
  dictionary mismatch; the current evidence (identical kernel property names in both
  builds) does not support one.

### Step 3: verification gates

After any change: exact-build fixture test (`make test-fixtures`), release-mode kernel
scan, `ReleaseFixtureTests` record-count update, then the read-only probe from Step 1
showing a non-green, correctly sized avatar, and only then a visual check in Photos.

## 8. Commands used (read-only)

```sh
tools/sshdev 'uname -a; ioreg -l; launchctl print user/501/com.apple.avatarsd; ps ax'
# unified log, read in place:
log show -D /var/db/diagnostics --last 24h --info --debug --style compact -P '<subsystem or message>'
# deployed kernel:
ipsw img4 im4p extract work-d331pap-hybrid27/Ramdisk/Kernelcache.im4p --output /tmp/.../kc.bin
# frameworks:
ipsw dyld extract <24B156 A12e DSC> /System/Library/PrivateFrameworks/ContactsUICore.framework/ContactsUICore -o /tmp/l8dsc9
```

`PASS` -- no code was changed, the deployed kernel contains both `IOSurfaceShared` stride fixes and the GPU-role fix, and the remaining avatar hypotheses are listed with their discriminating measurement.
