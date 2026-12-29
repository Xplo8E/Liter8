# Round 12: rear telephoto Camera lens and Photos profile avatar

> **Status update (2026-12-30):** Both issues are verified fixed on hardware (`iPhone11,6` / `d331pap`, `24B156` on `22H390`): Camera 2x telephoto (`5cf0fc3`, `teleExposureLimitsDisabled = true`) in [ROUND13_CAMERA_AVATAR_LEADS](ROUND13_CAMERA_AVATAR_LEADS.md) (`1x <-> 2x` switch timing measured in [ROUND17_DDI_JETSAM_CAMERA_EARLY_LOCALAUTH](ROUND17_DDI_JETSAM_CAMERA_EARLY_LOCALAUTH.md)), and Photos/Contacts profile avatar (stale pre-`d990e9c` `ABThumbnailImage` `format=0` rows cleared and contact photo re-saved) in [ROUND14_AVATAR_STALE_DB_AND_FAIRPLAY_VERIFY](ROUND14_AVATAR_STALE_DB_AND_FAIRPLAY_VERIFY.md). Historical Round 12 notes follow below.

- **Date:** 2026-12-23
- **Repo:** Liter8, HEAD `fa64ed6` (read-only slice `r12-camera-avatar`; only this report was written)
- **Device:** `iPhone11,6` (`D331p` / `d331pap`, iPhone XS Max), `24B156` userland on `22H390` kernel, RootHide jbroot, booted with Round 11 payloads. No serial, UDID, Apple ID, contact or avatar pixels are recorded here.
- **Evidence classes:** `[HW]` live device read-only (`tools/sshdev`, ioreg, live preferences), `[LOG]` device unified-log persisted files decoded on host (`log show --archive`), `[STATIC]` 24B156/22H390 shared cache or staged files, `[INFER]` reasoned, not hardware-tested.

## 0. Verdict

| # | Finding | Severity | State |
| --- | --- | --- | --- |
| 1 | Both rear modules are present and expected in the kernel and both CMIO streams exist; the kernel/ISP layer is not why only one rear lens is used | P1 (blocker for this symptom) | **root-caused negative** |
| 2 | Which physical module works: the upper lens is the wide-angle `Back Camera` (`PortTypeBack`, sensor `0x0403`); the non-working/not-offered module is the lower 2x telephoto `Back Telephoto Camera` (`PortTypeBackTelephoto`, sensor `0x0356`) | P1 | **narrowed** (`[HW]` mapping; physical orientation inferred from XS Max layout) |
| 3 | The live Round 10/11 camera patches are on disk and semantically correct: both capability tables point at the 43-entry cave and the D331p capability struct matches 22H390 D331p for all 132 shared scalar keys; the `.13` `D331`/`#6` CVA patch is applied | P1 | **verified** (`[STATIC]`) |
| 4 | Only remaining 24B156-specific config gap found for D331p `Back Dual Camera`: the donor `AVCaptureSession.plist` lacks the 24B156 key `synchronizedStreamsBaseZoomFactorOverrides` (present on 24B156 `D431` with `PortTypeBackTelephoto: 1.976, PortTypeBackWide: 1.0`) | P1 | **unverified** candidate (no live capture session to prove the link) |
| 5 | Photos launcher premise from Round 11 is wrong: `AvatarUI.framework/AvatarUI` **is** in the 24B156 shared cache and every dependency is in cache; `avatarsd` is idle only because its on-demand trigger has not fired this boot, not because it cannot load | P1 | **root-caused negative** |
| 6 | 24B156 `QuartzCore.framework/default.metallib` is a newer-GPU archive missing A12/G11P render pipeline functions; live `backboardd` logs show repeated CoreAnimation `Unable to find function ...` / `Metal failed to load render pipeline` while compositing UI | P1 | **proven problem at wrong layer for avatar geometry** |
| 7 | `MonogramPosterExtension` snapshots in `ContactsUI.Posters` measure `AssetSize = {413.3333, 896}` pt at `Scale = 3` on a `414 x 896` pt screen (`PersistenceScale = 1`), a reproducible spec/scale mismatch | P2 | **proven measurement; visible-location link unverified** |

---

## 1. Bug 1 — only the upper rear camera works

### 1.1 Symptom and physical module mapping

The operator reports all Camera modes work but only the upper rear module produces/uses an image; the XS Max has a wide-angle (26 mm, f/1.8) and a 2x telephoto (52 mm, f/2.4) rear camera.

- `[HW]` Live `ioreg -l -w0 -r -c AppleH10CamIn` reports, with no serials printed here:
  - `BackCameraExpected = Yes`, `BackTeleCameraExpected = Yes`, `FrontCameraExpected = Yes`, `FrontIRCameraExpected = Yes`
  - `BackCameraModuleFocusActuatorID = 2`, `BackTeleCameraModuleFocusActuatorID = 2`
  - `FirmwareLoaded = Yes`, `ISPFirmwareVersion = "36.501"`, both module serial properties non-empty (verified set, values redacted)
- `[HW]` Live `com.apple.cameracapture.volatile.plist` (regenerated `Dec 23 09:37`) contains `DeviceModel = D331p` and all rear sources:
  - Source 0: `Back Camera`, DeviceType 2, Position 1, `UniqueID ...built-in_video:0`, FocalLength 4.25, 24 formats, 20 format dictionaries
  - Source 1: `Back Telephoto Camera`, DeviceType 3, Position 1, `UniqueID ...built-in_video:2`, FocalLength 6.0, 21 formats
  - Source 2: `Back Dual Camera`, DeviceType 4, Position 1, `UniqueID ...built-in_video:3`, `SynchronizedStreamUniqueIDs = [built-in_video:0, built-in_video:2]`, `BravoSwitchOverVideoZoomFactors = [2.0]`, `VideoZoomFactorsForDepthDataDelivery = [2.0]`
- `[HW]` `cameracaptured` creates 4 CMIO streams at every boot and has both rear streams: `Back`, `BackTelephoto`, `Front`, `FrontInfrared` (`[LOG]` 09:37:06 init lines; same in 09:00 and 20:52 boots).
- `[HW]` `D331p/CameraSetup.plist` (md5 `5e56c8b3…`, identical to 22H390) maps `PortTypeBack -> 0x0403` and `PortTypeBackTelephoto -> 0x0356`.

So the kernel, firmware, sensor discovery, `CameraSetup.plist` port map and `AVCaptureSession.plist` device list all expose both modules. Which lens is "upper" is physical: on the XS Max vertical dual-camera pill the wide-angle lens is the top/upper lens and the telephoto is the lower lens; the device evidence identifies the *unused* source as `BackTelephoto` (FocalLength 6.0, DeviceType 3), not a missing hardware module. `[INFER]` physical top/bottom orientation is from the XS Max layout, not an on-device physical measurement.

### 1.2 Live patched state (`[STATIC]`, read from the device)

The Round 10/11 patches were not lost or overwritten when Round 11 re-deployed `.13`:

1. **Capability table in `.25.dylddata`**: located both live caves by searching the deployed `.25.dylddata` for `D321-D331-D331p`:
   - cave 1 at file offset `17179032`, cave 2 at `18078880`
   - each has the 43-entry table, `D321-D331-D331p`, `N84-N841`, `iOS 12.0`, the D331p struct and N841 struct.
   - live D331p struct bytes equal the 24B156 `N104` struct plus all 26 + 26 overrides; comparing by **key name** with the 22H390 D331p capability struct from the 22H390 cache gives **0 mismatches across all 132 shared scalar keys** (bool, float, int64; 100 bool keys plus 32 numeric keys parsed from `AVGQCameraCapability` getter/`AVGQCameraCapability` keys). Relevant live values:
     - `AVGQDeviceSupportsBravoCamera` (offset `0x0D`) = `1`
     - `AVGQDeviceSupportsBravoPortrait` (`0x0E`) = `1`
     - `AVGQDeviceSupportsWideBravoCamera` (`0x4A`) = `0`
     - `AVGQRearFacingTelephotoCameraCapability` (`0x82`) = `1`
     - `AVGQWideCameraToTelephotoCameraRelativeZoomFactor` (`0xD4`) = `2.0` (`00 00 00 40`)
     - `AVGQRearFacingTeleCameraFocalLengthIn35mm` (`0x1C0`) = `52`
     - `AVGQRearFacingCameraSuperWideCameraCapability` (`0x77`) = `0`
   - loader retarget present in live `.13` at `0x9da57c`: `7c 05 80 52` (`mov w28,#0x2b`, 43 entries), and the `adrp x19`/`add x19` retarget bytes differ from clean.
2. **CVA `.13` patch**: live `.13` slice at `0xa00438` has `R..` block and at record offset `0xa0044c` bytes `c8 00` = `mov w8,#0x6` (clean was `48 00` = `#0x12`); cstring page record is present (resolver precondition). `.13` mtime `Dec 22 16:45`.
3. **`AVFCapture` `.11`** mtime `Dec 20 08:28`, capability cave/loader present.

Therefore the two obvious patch layers are **correct**, the capability table tells AVFoundation/CameraUI that the wide+telephoto dual camera and telephoto lens exist, and `AppleCVAPhoto` accepts enum 6/7. The failure that remains is at the **24B156 userland→A12 resource/schema boundary**, not in the repaired capability values.

### 1.3 Concrete 24B156-only device/port table gap

`[STATIC]` Compare D331p and D431 `AVCaptureSession.plist` from the 24B156/22H390 mounts for `Back Dual Camera`:

| Key | D331p (deployed from 22H390) | D431 (24B156 base) |
| --- | --- | --- |
| `synchronizedStreamsBaseZoomFactorOverrides` | **absent** | `{PortTypeBackTelephoto = 1.976; PortTypeBackWide = 1.0;}` |
| `previewQualityAdjustedPhotoFilterRenderingSupported` | absent | `True` |
| `stillImageDepthDataType` | `1` | `2` |
| `synchronizedStreamsSwitchOverParameters` | identical | identical |
| `SynchronizedStreamUniqueIDs` / switch factors in SourceInfo | `[Back, BackTelephoto]`, `[2.0]` | present |

`[STATIC]` 24B156 `CMCapture` contains the new keys `synchronizedStreamsBaseZoomFactorOverrides`, `SynchronizedStreamsBaseZoomFactorOverrides`, `baseZoomFactorsByPortType`, `SynchronizedStreamsBaseZoomFactorCalibrations`; 22H390's D331p plist predates them. D331p's `Back Dual Camera` is the only rear virtual device with a synchronized telephoto constituent; without the 24B156 override map, the stream group's tele base zoom factor has no override entry for `PortTypeBackTelephoto`. This is a plausible, exact owning-layer cause of "virtual dual camera falls back to single wide camera → only upper lens used/offered", and it is the only device/port-table difference found between the working 24B156 D431 schema and deployed D331p schema. **[INFER] the causal link is not proven because no live Camera session could be captured (see §3).**

No `D331p`/`D331`/`D321` model entries exist in 24B156 `CMCapture` capability/device strings (full-image scans in Round 10/11 and this pass's 24B156 `CMCapture` string scan); those absence sites are already repaired by the Round 10/11 cave and `.13` patch.

### 1.4 Proposed smallest fix (owning layer)

- **File:** `scripts/hybrid_board_assets.py` (board asset staging for `D331p`) — locate the donor `CMCapture.framework/D331p/AVCaptureSession.plist` copy step; after copying the 22H390 donor plist, apply a **semantic metadata completion** transform to `Back Dual Camera`:
  - add `synchronizedStreamsBaseZoomFactorOverrides` with `PortTypeBackWide = 1.0` and `PortTypeBackTelephoto = telephotoFocalLength / wideFocalLength` computed from the same staged `CameraSetup.plist` / source focal lengths (or the authentic D331p calibration if measurable), with a fixed fallback only for the measured `22H390` value; do not copy D431's 1.976 blindly because that is a different sensor.
  - keep all existing keys/values and the code-signature resource seal path unchanged (the staging script already copies/re-signs the resource tree; verify with its manifest).
- **Why semantic, not offset-based:** the change reads the board's `AVCaptureSession.plist` and `CameraSetup.plist` and adds only the missing newer-schema key derived from the board's own focal lengths; no binary offset, no fixed instruction, and no model-name spoofing.
- **Alternative if the generic camera path is verified to require more:** the same transform should be generated from the D331p `AVCaptureSession.plist` schema comparison against the 24B156 `D431` plist (differential key set), never a wholesale copy of D431's resource file.

### 1.5 Regression risk

- Adding the override changes only the `Back Dual Camera` synchronized-stream zoom calibration on D331p; low risk to wide-only capture and front camera.
- Must verify numeric base zoom (should be close to 2.0× for XS Max wide→tele) and that `Back Dual Camera` stream group initialization still creates both `Back` and `BackTelephoto` streams; if the key is wrong the dual camera may fail to start rather than fall back, so keep a guarded fallback to the prior plist on parse failure and validate `Info.plist` parse + expected keys before publishing.
- `previewQualityAdjustedPhotoFilterRenderingSupported` / `stillImageDepthDataType` are separate Round 6 items and should not be changed in this fix without live tests.

### 1.6 Smallest discriminating on-device test

Without launching any daemon or changing persistent state, on an unlocked boot (operator permission required for app launch):

1. Open Camera.app, switch 1x → 2x → 0.5x, verify the 2x pill appears and the preview changes focal length.
2. Capture `cameracaptured` log (`l8oslog --debug -p cameracaptured`) and look for:
   - `copyStreamsWithPortTypes ... PortTypeBackTelephoto` and a second active stream during 2x;
   - `SynchronizedStreams` / `baseZoomFactorsByPortType` / `Only support Tele + Wide combo` or `Unable to build baseZoomFactors`.
3. Then re-run with the plist patch staged; the single discriminating signal is whether `PortTypeBackTelephoto` transitions to streaming/active when 2x is selected. If the 2x pill is absent before any session, inspect CameraUI's `AVGQ...` queries first; if present but switching does nothing or falls back, the synchronized-stream/plist hypothesis is tested directly.

---

## 2. Bug 2 — Photos profile avatar drawn at the wrong location/scale

### 2.1 What was re-checked live (`[HW]`, `[LOG]`, `[STATIC]`)

- Round 11's "`avatarsd` cannot reach `AvatarUI.framework`" claim is **not supported**:
  - `[STATIC]` `ipsw dyld image` / `extract` shows `/System/Library/PrivateFrameworks/AvatarUI.framework/AvatarUI` exists in the 24B156 shared cache (VM size `0x3a63e000`, loadable). `otool -L` on it lists only cache-resident frameworks (AvatarPersistence re-export, UniformTypeIdentifiers, CoreMedia, CoreGraphics, ImageIO, UIKit, QuartzCore, AvatarKit, SceneKit, AVKit, etc.).
  - `[STATIC]` The on-disk `avatarsd` (`AvatarPersistence.framework/Support/avatarsd`) LC_LOAD_DYLIBs include `/System/Library/PrivateFrameworks/AvatarUI.framework/AvatarUI` (`406.200.1`) and all other dependencies are present; `AvatarUI` is a prebuilt loader-managed cache dylib, so absence of an on-disk `AvatarUI` file is normal.
  - `[HW]` Current boot: `launchctl print user/501/com.apple.avatarsd` = `state = not running`, `runs = 0`. No dyld error in the decoded persisted log; prior boots (`[LOG]` Dec 22 20:53 / 21:33 / 23:12, Dec 23 09:01) show avatarsd CloudKit access approvals, not load failures. `avatarsd` is an on-demand service; `runs=0` is idle, not proof of a load defect.
  - `[LOG]` `[com.apple.ContactsUI:AvatarView] No avatarRecipeData on ContactID` appears for notification avatars (SpringBoard, 09:38); these are System Image/ephemeral contacts, not the Photos profile avatar.
- `[STATIC]` The Photos profile path is in-process `ContactsUICore`/`PhotosUICore` (`LemonadeProfileButton`, `LemonadeProfileIconView`, `AccountViewAvatar`, `AccountViewPlaceholderAvatar`), not `avatarsd`; PhotosUICore strings include `avatarView, labelsContainer`, `profileButtonShapeOutset`, `allowProfileIcon` and `[PXAvatarUtilities] Monogram created`.
- `[HW]`/`[STATIC]` Poster metadata from the live `ContactsUI.Posters/PosterSnapshotCache.bundle` (`cache.db`, 8 records) is consistent across all providers (both `ContactsUI.MonogramPosterExtension` and `AvatarUI.AvatarPosterExtension`):
  - `_assetSize = {413.33333333333331, 896}` pt
  - `_snapshotScale = 3.0`, `_persistenceScale = 1.0`
  - `Snapshot.pks/Contents/Info.plist`: `PUIPosterSnapshotBundleInfoKeyAssetSize = "{413.33333333333331, 896}"`, `KeyScale = 3`, `KeyPersistenceScale = 1`, `SnapshotLevels` NSSet `{-2000,-1000,-500,1000}`.
  - screen measured earlier: `414 x 896` pt at scale 3 (`1242 x 2688` px). The poster width is `1240` px, 2 px narrower than the display, and the cache records `PersistenceScale = 1` while the snapshot was rendered at `Scale = 3`.
- `[LOG]` Live persisted log on this boot (`[LOG]` `/tmp/r12.logarchive`, decoded with the 24B156 `dsc/07EF4A9A...` uuidtext) shows the CoreAnimation/QuartzCore pipeline mismatch in the compositor:
  - `2026-12-23 09:56:18.353 ... [com.apple.coreanimation:Metal] Metal failed to load render pipeline`
  - `Unable to find function "TimgA3Xhfcxn_Isrc" ... in binary archives`
  - dozens more (`TimgA3...`, `TimgA2...`, `TcimA3...`, `TbdsA3...`, compute pipelines) from process 72 during screen wake and UI compositing.
  - `[STATIC]` `24B156` `QuartzCore.framework/default.metallib` stores `T...A3...`/`A4...` function names, while `22H390`'s stores `T...A2...` names (ROUND11_PHOTOS_PIPELINES_CPL §4.1). The A12 driver looks up functions that the deployed newer-GPU archive lacks.

### 2.2 Root cause assessment

The **launcher defect from Round 11 is refuted**; the avatar is not failing because `avatarsd` cannot load `AvatarUI`. Two real defects remain measured:

1. **Proven at the owning layer:** the hybrid overlay leaves 24B156's non-A12 `QuartzCore/default.metallib` on an A12 device; CoreAnimation's Metal pipeline lookups fail at runtime (`[LOG]` 09:56:18). Any UIKit/CoreAnimation-drawn view, including the circular profile avatar and its masking/shadow layers, falls back when the render pipeline can't be loaded. This is a concrete candidate for the wrong draw geometry/location and for other "wrongly drawn" UI; it is **not yet proven to be the sole cause of the avatar's location** (the same logs cover all UI).
2. **Measured spec/scale mismatch:** the poster snapshot is rendered at `413.333 x 896` pt at scale 3 (`1240 x 2688`) though the screen is `414 x 896` pt (`1242 x 2688`), and the cache pairs `_snapshotScale = 3` with `_persistenceScale = 1`. If the profile avatar consumes the poster snapshot at `persistenceScale` (1) instead of `scale` (3), the 3×-resolution monogram is placed at 3× its intended point size and anchored by its top-left/origin, which looks like the avatar drawn at the wrong location/scale. Which consumer reads which key is **unverified** (needs the in-process discriminator in §2.4).

### 2.3 Proposed smallest fix (owning layer)

- **File:** `scripts/hybrid_board_assets.py` (or the board-asset manifest path used by `hybrid_rootfs.py`) — extend the existing A12/GPU bundle transplant scan to include `QuartzCore.framework/default.metallib` (same owning layer that already transplants `AGXMetalA12.bundle` / `MTLCompiler`; do not touch source Swift or on-device `/System` by hand).
- **What changes:** when staging a `24B156` hybrid rootfs for `D331p`/A12, stage the matching `22H390` `QuartzCore.framework/default.metallib` (hash-checked against the pinned 22H390 resource, with the framework's `Info.plist`/version compatibility kept from the staged tree, and fail closed if the donor file is absent or mismatched). The transform is semantic: it selects the A12 function archive by verifying the archive contains the A2 pipeline symbols (e.g., `TimgA2Xhfcx_Isrc`) and not by a byte offset; if a newer 24B156 code path requires a newer symbol set, merge/keep the newer archive instead of downgrading blindly (record the decision in the manifest).
- **Do not** re-enable/launch `avatarsd` or rewrite `ContactsUI.Posters` from this fix; the poster cache is regenerated by the system after the render pipeline is fixed.

### 2.4 Regression risk

- Replacing `QuartzCore/default.metallib` affects all CoreAnimation compositing; if the 22H390 archive lacks a function the 24B156 UIKit/CA code asks for, rendering could fail differently. Must verify the archive's function set covers both the A2 and any 24B156 A3 symbols actually referenced by 24B156 `QuartzCore`/CA; compare symbol names before publishing.
- Resource replacement must preserve framework signature/CodeResources handling already used by the overlay (do not bypass existing hash/signature verification).
- Poster spec mismatch is independent: if the avatar still appears wrong after the metallib transplant, do not "fix" it by editing Apple's `ContactsUI.Posters` cache; trace the consumer of `PUIPosterSnapshotBundleInfoKeyPersistenceScale` vs `KeyScale` first and then patch at the monogram poster staging/spec layer.

### 2.5 Smallest discriminating on-device test

1. Stage the QuartzCore A12 metallib in the hybrid overlay, reboot (operator-approved), open Photos → profile avatar, and check `l8oslog --debug -p backboardd` for absence of `Unable to find function` lines during UI rendering; visually verify avatar position/scale. This tests the proven CA pipeline defect.
2. If the avatar is still misplaced, run the Round 11 §5.1 in-process probe (read-only, synthetic contact) comparing `CNUILikenessRenderingScope` / `MonogramView` image size vs `MonogramSpecs.pointSize * scope.scale`, and read `PUIPosterSnapshotBundleInfoKeyPersistenceScale` vs `KeyScale` in the consumer; the discriminator is whether `bytesPerRow == width*4` and `width == pointSize*scale` with the final `UIImage.scale` equal to 3. If the probe is clean, the remaining defect is in `PhotosUICore`'s `LemonadeProfileIconView`/`AccountViewAvatar` layout consumption, not in avatarsd or ContactsUICore.

---

## 3. Not verified / limits of this slice

- No camera session was possible: the device was locked (`UI(Lock)`, `Cam(Cold)`) throughout this read-only slice, Camera.app launched at 09:43:38 and suspended at 09:43:39 without a capture session, and the hard limits forbid launching apps/daemons or restarting services. Therefore the link from missing `synchronizedStreamsBaseZoomFactorOverrides` to "tele lens not offered" is **unverified**, and the 2x test in §1.6 is required to decide it.
- No avatar screenshot or in-process UIKit probe was run; the QuartzCore pipeline defect is proven by live logs, but whether it alone accounts for the avatar location/scale is unverified.
- No device state was modified: only read-only SSH commands, host-side copies into `/tmp`, and this report file. No repo source files were edited.

## 4. Reproduce commands (read-only)

```sh
# kernel camera modules (serial fields intentionally not captured in report)
tools/sshdev 'ioreg -l -w0 -r -c AppleH10CamIn'
# camera source/device/port table (redact serials before sharing)
tools/sshdev 'base64 /rootfs/private/var/mobile/Library/Preferences/com.apple.cameracapture.volatile.plist' | base64 -d > /tmp/volatile.plist
# live capability cave / CVA patch checks
tools/sshdev 'grep -abo "D321-D331-D331p" /rootfs/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.25.dylddata'
tools/sshdev 'dd if=/rootfs/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.13 bs=1 skip=10486784 count=320 2>/dev/null | base64' | base64 -d | xxd
# Photos poster metadata (metadata only)
tools/sshdev 'base64 /rootfs/private/var/mobile/Library/Caches/com.apple.ContactsUI.Posters/PosterSnapshotCache.bundle/cache.db' | base64 -d > /tmp/cache.db
sqlite3 -line /tmp/cache.db "select _posterProvider,_assetSize,_snapshotScale,_persistenceScale from _PUIPosterSnapshotCacheRecord;"
# Photos compositor pipeline failure evidence (from persisted device log archive)
log show --archive /tmp/r12.logarchive --info --debug --style compact --start '2026-12-23 09:55:30' --end '2026-12-23 09:58:00' 2>/dev/null | grep -aiE 'Metal failed to load render pipeline|Unable to find function'
```

**Status: BLOCKED** for the camera root-cause confirmation (device locked; no live capture session; app/daemon launch prohibited), with a **proven** `QuartzCore/default.metallib` A12 pipeline defect and a **refuted** `avatarsd`→`AvatarUI` launcher claim for Photos. Report: `docs/research/ROUND12_CAMERA_AVATAR.md`

---

## 5. Round 12 implementation — rear telephoto `synchronizedStreamsBaseZoomFactorOverrides`

- **Changed:** `scripts/hybrid_board_assets.py` now completes the staged `D331p` `CMCapture.framework/D331p/AVCaptureSession.plist` for the 24B156 schema. It reads the target 24B156 `CMCapture.framework/*/AVCaptureSession.plist` board schema and only acts when a `Back Dual Camera` reference carries `synchronizedStreamsBaseZoomFactorOverrides` with `PortTypeBackWide` and `PortTypeBackTelephoto` (true for 24B156 `D421`/`D431`). If the staged D331p `Back Dual Camera` already has the key, it is left byte-for-byte untouched; missing or malformed `Back Camera`/`Back Telephoto Camera`/`Back Dual Camera` devices, missing synchronized companion keys, malformed override values, or malformed reference schemas fail closed with `BoardAssetError`.
- **Value and provenance:** `PortTypeBackWide = 1.0` and `PortTypeBackTelephoto = 2.0`. The telephoto/wide ratio is the measured 22H390 D331p capture source table value (`BravoSwitchOverVideoZoomFactors = [2.0]`, `WithoutFudge = [2.0]` for `built-in_video:3`), not D431's 1.976 and not the `CameraSetup.plist` physical focal pair `6600/4000 µm` (ratio 1.65; 24B156 D431 has the same 6600/4000 pair but a calibrated 1.976 FOV zoom override). D331p donor sensor data is verified before applying: `DefaultSensorIDs` maps `PortTypeBack = 0x0403` and `PortTypeBackTelephoto = 0x0356` to distinct sensors and has positive wide/tele focal calibration. The original binary plist format and all existing keys/values are preserved; the staged file is re-parsed and the added override verified before writing.
- **Integration:** `scripts/hybrid_rootfs.py` calls the completion after donor staging, before manifest hashing, and refreshes `boardAssets.totalMissingBytes` for the changed staged size. `stage_board_assets` applies the same transform and records the final `sha256`/`size` plus donor `bootSHA256`/`bootSize` in its manifest.
- **Other 24B156-only keys (static check):** comparing 24B156 `D431` against 22H390 `D331p` `Back Dual Camera`, the only other missing key is `previewQualityAdjustedPhotoFilterRenderingSupported` (not a synchronized-stream key; a separate Round 6 item and intentionally unchanged here). No other plist-level synchronized dual-stream keys are missing; `stillImageDepthDataType` differs (1 vs 2) and D331p's `synchronizedStreamsSlaveFrameRates` carries the extra `ElevatedSlaveFrameRateZoomFactorRange = [1.5, 2.5]`, both left unchanged. Code-side 24B156 CMCapture strings `SynchronizedStreamsBaseZoomFactorCalibrations` / `baseZoomFactorsByPortType` are not plist keys and have no D331p plist omissions.
- **Verified (static/fixture/host):** unit tests in `Tests/test_hybrid_board_assets.py` (positive transform on binary plist with key preservation; never overwrite existing value; skip when 24B156 reference lacks the key; fail closed on malformed existing override, missing telephoto device, malformed reference); host staging test in `Tests/test_hybrid_rootfs.py` (`prepare_hybrid_bundle` + `verify_staged_bundle` positive and malformed fail-closed). Also staged real 22H390 D331p donor files against the read-only 24B156 `/tmp/r12logs/os24` target: 46 camera files staged, override `{PortTypeBackWide: 1.0, PortTypeBackTelephoto: 2.0}`, manifest hashes match the transformed plist.
- **Needs the device (unverified):** whether this plist completion causes `AVFoundation` to offer/activate the 2× telephoto lens on the hybrid 24B156 userland. Exact on-device check after the parent deploys the rebuilt bundle: confirm `plutil`/`base64` of `/System/Library/PrivateFrameworks/CMCapture.framework/D331p/AVCaptureSession.plist` shows the override, open Camera and switch 1x → 2x → 0.5x, then capture `cameracaptured` logs and look for a second active `PortTypeBackTelephoto` stream and absence of `Unable to build baseZoomFactors` / single-wide fallback during 2x.

## Round 12 implementation (GPU stack slice, §2 QuartzCore metallib)

`scripts/hybrid_rootfs.py` now scans `QuartzCore.framework/default.metallib` by its fat
container slices (not offsets): when the 22H390 donor has the A12/g11p `APPLEGPU` slice
(`cpusubtype 0x72`) + AIR slice and the userland copy lacks `0x72`, it stages the donor
`default.metallib` (and differing `default.pipelinelib` files) with category
`framework_metallib` and a `frameworkMetallib` manifest section, with SHA-256 readback and
fail-closed checks for a malformed/aslice-less archive or a staged file still missing
`0x72`. Tests: `Tests/hybrid-rootfs-tests.py` synthetic cases. Host-verified only; on-device
check is the same `backboardd` log check in `ROUND12_UNITY_NC_FREEZE.md` plus Photos profile
avatar geometry after reboot. The poster scale mismatch in §2.2 is untouched.
