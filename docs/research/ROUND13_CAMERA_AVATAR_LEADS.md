# Round 13: telephoto fallback and avatar thumbnail leads

- **Date:** 2026-12-23
- **Device:** iPhone11,6 (D331p), 24B156 userland on the 22H390 boot chain, RootHide.
- **Evidence labels:** `[HW]` live device, `[LOG]` unified log, `[STATIC]` 24B156 shared cache, `[INFER]` reasoning only.
- **State:** camera 2x fix verified on device 2026-12-29 (below); avatar thumbnail issue verified fixed 2026-12-29 (stale pre-`d990e9c` DB cache, below).
- **Update:** the phone dropped off USB and Wi-Fi at about 22:00 during the original session. Both leads resumed on 2026-12-29.

## 1. Camera: 2x falls back to the wide lens

### Observations

- `[HW]` The operator selected 2x and covered the top lens. The preview went black, so 2x was drawn from the wide (top) module.
- `[LOG]` In 2x the telephoto stream starts and delivers frames, about 30 fps. In the same second, `BWBravoStreamSelector` logs `Recommending stream switch from PortTypeBack to PortTypeBackTelephoto based on reason 1`. It then logs `Recommending stream switch from PortTypeBackTelephoto to PortTypeBack based on reason 1`. Seen at 21:57:54 and 21:58:33.
- `[HW]` The deployed `D331p/AVCaptureSession.plist` Back Dual Camera carries the same `synchronizedStreamsSwitchOverParameters` as 24B156 D431: `wideToTeleFocusDistance 55`, `teleToWideFocusDistance 50`, `gainHysteresisLag 1.3`, `minLuxLevelChange 2.0`. It also carries the Round 12 `synchronizedStreamsBaseZoomFactorOverrides`.

### What the selector checks `[STATIC]`

The ivar layout comes from `-[BWBravoStreamSelector initWithStreamSelectionAttributes:wideStream:teleStream:superWideStream:cameraCalibrationValid:]`:

- `+0x8` holds the wide stream, `+0x10` the tele stream and `+0x18` the super-wide stream.
- `+0x3c` holds `wideToTeleFocusDistance` and `+0x38` holds `teleToWideFocusDistance`.
- If the tele stream reports `MinimumFocusDistanceFacingUp` or `MinimumFocusDistanceFacingDown`, both thresholds are replaced:
  - `+0x3c = max(up, down) * 1.1`
  - `+0x38 = +0x3c - (55 - 50)`
- `+0x4a` holds `teleExposureLimitsEnabled`, which is the negation of the switch-over key `teleExposureLimitsDisabled`.

`-[BWBravoStreamSelector _telephotoLimitsReachedForFrameStatisticsByPortType:debugInfo:]` returns true in either of these cases:

- Exposure limits are enabled, and tele has spent more than 2 frames at its maximum gain or maximum EIT. The counters are at `+0x16c` and `+0x170`.
- The wide stream's focus distance is below `+0x38`.

`-[BWFigVideoCaptureDevice _deviceWillStartStreaming]` seeds the maximum gain. It reads the tele stream's `AEMaxGain` property as 8.8 fixed point, and the value starts at `0` if the read fails. It then calls `setTeleMaxAEGain:` and `setTeleMaxEIT:`.

### Candidate causes, ranked `[INFER]`

1. **Tele `AEMaxGain` or `maxEIT` is 0 or unsupported on the 22H390 ISP firmware.** Every tele frame would then count as "at maximum gain", so the selector leaves tele after 2 frames. This matches the sub-second bounce.
2. **The tele minimum focus distance is reported in a unit the 24B156 selector does not expect.** The thresholds would become far larger than 55/50, so wide focus would always look "too close" for tele.

### Discriminating test (pending)

1. Read the tele stream's `AEMaxGain`, `MinimumFocusDistanceFacingUp` and `MinimumFocusDistanceFacingDown` from inside `cameracaptured`.
2. Alternatively, stage a reversible copy of the D331p plist with `teleExposureLimitsDisabled = true` and repeat the covered-lens 2x test.
3. If the preview stays live with the top lens covered, cause 1 is confirmed. The fix then belongs in `scripts/hybrid_board_assets.py`, next to the Round 12 base-zoom override.

### Verified (2026-12-29) `[HW]`

- The fix (`5cf0fc3`, `scripts/hybrid_board_assets.py`) was deployed by replacing
  `/mnt1/System/Library/PrivateFrameworks/CMCapture.framework/D331p/AVCaptureSession.plist`
  over 22H390 SSHRD with the staged 12,155-byte file (sha256
  `a909d5825fa2d496e43afebf0645d62f713eed1a031607a174d48ebd2d645e3c`), adding
  `synchronizedStreamsSwitchOverParameters.teleExposureLimitsDisabled = true`
  to `Back Dual Camera` and changing no other key. Original saved to Data.
- `[HW]` Operator test in Camera: tap 2x, cover the top lens: the preview
  stayed live the whole time (iPhone11,6, 24B156 userland on 22H390).
- `[LOG]` `cameracaptured` 09:03:47-09:03:52: `BWBravoStreamSelector` switched
  `PortTypeBack` -> `PortTypeBackTelephoto` (`reason 1`), primary stream
  `BackTelephoto`, frames streamed (`BackTelephoto Camera`, ~13.5 fps). The
  selector did not switch back to `PortTypeBack` while the top lens was
  covered. Cause 1 confirmed.

## 2. Photos/Contacts avatar drawn top-left with green fill

### Measurements `[STATIC]` from AddressBookImages.sqlitedb

The data is the operator's own DB copy. No pixels are reproduced here.

- Each `ABThumbnailImage` `format=0` thumbnail is 320x320. Only its top-left 267x267 square holds the image.
- The rest of each thumbnail is the solid colour `(0, 135, 0)`.
- This holds for both records checked: the Me card (a 640x661 source with crop 640) and a 320x320 contact.
- The `format=5` copies and the `ABFullSizeImage` sources are correct. They have no green.
- 267/320 = 0.834. That is the same factor for a 2:1 downscale and for a 1:1 copy, so every thumbnail is drawn at 5/6 of its intended size.
- `(0, 135, 0)` is exactly BT.601 video-range YCbCr `(0, 0, 0)`. It is an untouched, zero-filled `420v` destination.

### Conclusion `[INFER]`

The avatar is not drawn in the wrong place by the UI. The stored thumbnail itself is wrong: a hardware or accelerated scaler writes a destination rectangle 5/6 of the requested size into a zeroed YCbCr surface. This points at the scaler path:

- `IOSurfaceAccelerator`
- `AppleM2ScalerCSCDriver`, which runs from the 22H390 kernel under 24B156 userland

### Verified fixed (2026-12-29) `[HW]`

- Round 14 probes confirmed every live scaler / `VTPixelTransfer` / `ImageIO` /
  JPEG path renders full `320x320` with zero green on the post-`d990e9c` kernel;
  `AddressBookImages.sqlitedb-wal` had last been written before `d990e9c`
  (`IOSurfaceShared` map stride `0xb8 -> 0xd0`). See
  [ROUND14_AVATAR_STALE_DB_AND_FAIRPLAY_VERIFY](ROUND14_AVATAR_STALE_DB_AND_FAIRPLAY_VERIFY.md).
- After backing up `AddressBookImages.sqlitedb*`, deleting the two stale
  `ABThumbnailImage` `format=0` rows, and re-saving the contact photo in
  Contacts, the operator confirmed Photos and Contacts render the avatar
  correctly.

The fault looks like a struct or parameter-layout mismatch, similar to the Round 12 CMWake bridge.

### Next steps (pending)

1. Run a probe on the device. It should call `IOSurfaceAcceleratorTransferSurface` for 640->320 and 320->320 into a zeroed `420v` surface, then measure the written rectangle.
2. If the probe reproduces the 5/6 rectangle, diff the 22H390 and 24B156 `AppleM2ScalerCSCDriver` user-client argument layouts and bridge them in the kernel resolver.
3. After the fix, regenerate the thumbnails. Clearing the `ABThumbnailImage` `format=0` rows lets Contacts rebuild them. Do that only with operator approval and a backup.
