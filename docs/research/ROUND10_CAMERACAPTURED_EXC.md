# Round 10: live capture & proper fix design for the `cameracaptured` `CVAVideoPipelineDevice` exception

- **Date:** 2026-12-21
- **Repo:** Liter8, head `630ba94`
- **Agent:** research sub-agent
- **Device class:** iPhone XS Max (`D331p`, A12 `T8020`), hybrid `24B156` (iOS 27.2.1) userland on the `22H390` kernel boot
- **Method:** read-only SSH (`tools/sshdev`) for `launchctl`, `ps`, `sysctl`, `mgroot`/`mgask` and the on-disk CrashReporter tree; the archived unified log in `/private/tmp/l9/arch2.logarchive` (read with the host `log` tool); `ipsw dyld` over the local `24B156` dyld shared cache for `CMCapture` and `AppleCVAPhoto`; the mounted `22H390` System volume at `/private/tmp/l9/os22` for the platform-resource comparison. No process was restarted, no system or JB file was written, no repo file other than this one was modified.

## 0. Evidence classes used below

- **[LIVE]** observed directly on the device or in its archived logs this session.
- **[BINARY]** read from a shipped binary or plist at a named address/hash.
- **[DOC]** taken from an earlier Liter8 research note (cited).
- **[INFER]** reasoned from the above; not directly observable without a deeper probe.

---

## 1. Headline answer

**The exception string, captured verbatim [LIVE]:**

```text
*** Terminating app due to uncaught exception 'NSInternalInconsistencyException',
reason: 'Failed to find CVAVideoPipelineDevice for modelSpecificName: D331p, isFrontCamera: 0, zoomFactor 2.000000'
```

- `modelSpecificName` = `"D331p"` (exactly the board short name, no `AP` suffix).
- `isFrontCamera` = `0` (rear camera).
- `zoomFactor` = `2.0` (the 2x telephoto-style zoom request).
- It happened three times in a row (pids `70`, `6103`, `6119`) at `08:39:13`, `08:39:14`, `08:39:19` on the `2,105`-record boot, all from the same `com.apple.bwgraph.streaming-filters.processor-preparation` queue.

**Cause: iOS 27 `24B156` `CMCapture` dropped A12 (`D321`/`D331`/`D331p`) from the `BWStreamingCVAFilterRenderer` device-family chain. It is a dropped-A12 case, not string drift.**

The string is correct. `FigCaptureGetModelSpecificName()` returns `"D331p"` because it is `MobileGestalt_copy_hwModelDescriptionForCamera` with the `AP`/`DEV` suffix trimmed [BINARY], and the live `mgask HWModelDescriptionForCamera` returns `D331pAP` [LIVE]. The `24B156` mapping chain simply has no `D331` branch, so `D331p` falls through all 57 family comparisons into the throw.

One correction to Round 9's §4: the `N104` branch is **not** reached by a `D331p` name. `-[NSString hasPrefix:]` compares the literal prefix `"N104"` against the receiver `"D331p"`, so a `D331p` board never matches it [BINARY]. Round 9's claim that `D331`/`D431` are "expected to match the `N104` branch" is wrong.

---

## 2. Live baseline

| Item | Value | Evidence |
| --- | --- | --- |
| Kernel | `Darwin 24.6.0 ... xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`, `iPhone11,6` | [LIVE] `uname -a` |
| Userland | `iPhone OS 27.2.1`, build `24B156` | [LIVE] `sw_vers` |
| `hw.target` / `hw.model` / `hw.machine` | `D331pAP` / `D331pAP` / `iPhone11,6` | [LIVE] `sysctl -n` |
| `com.apple.cameracaptured` | loaded, last exit status `0`; `ps` shows `/usr/libexec/cameracaptured` pid `70` | [LIVE] `launchctl list`, `ps ax` |
| Boot | `08:08` uptime, boot time `2026-12-21 21:23:47` | [LIVE] `uptime`, `kern.boottime` |
| `.ips` for `cameracaptured` | `cameracaptured-2026-12-21-083915.ips` (pid `70`) and `-083920.ips` (pid `6119`), under `/private/var/mobile/Library/Logs/CrashReporter` (visible at `/rootfs/...` from the JB shell) | [LIVE] |
| Exception class | `EXC_CRASH` / `SIGABRT`, `asi = {libsystem_c.dylib: ["abort() called"]}` | [LIVE] `.ips` |
| Faulting frame | `-[BWStreamingCVAFilterRenderer prepareForRenderingWithParameters:inputVideoFormat:inputMediaPropertiesByAttachedMediaKey:] + 3336`, `CMCapture` uuid `bfccb26a-7cc0-3ade-b061-279ff0f073b9` | [LIVE] `.ips` `lastExceptionBacktrace` / `faultingThread` |
| `l8hybrid27.dylib` | loaded in `cameracaptured` (uuid `66be1100-1540-3d31-b9b3-6591e95a43bc`), no `l8` frame in the stack | [LIVE] `.ips` `usedImages` |

`+3336` = `0xd08`, the return address after the `bl _objc_exception_throw` at `+0xd04`, which confirms Round 9's arithmetic [BINARY].

No `.ips` was produced on the current boot (no camera session), so the exception was read from the archived unified log instead [LIVE].

---

## 3. Static analysis

### 3.1 The throw and the name source (`24B156` CMCapture, cache UUID `07EF4A9A-…`, base `0x1b0a63000`)

- `0x1b0e00430 bl _FigCaptureGetModelSpecificName`, result kept in `x23`, later passed as `%@` [BINARY].
- `FigCaptureGetModelSpecificName` (`0x1b0a75cb4`) is a cached-global getter. Its `dispatch_once` block (`0x1b0a75cf0`) calls `MobileGestalt_get_current_device` then `MobileGestalt_copy_hwModelDescriptionForCamera`, strips a trailing `"AP"` or `"DEV"`, normalizes `"v64s"` → `"V64s"`, and stores the result [BINARY].
- Live value: `mgask HWModelDescriptionForCamera` → `D331pAP` [LIVE], so the name is `D331p`. There is no drift: the same query also returns `D331pAP` for `HWModelDescriptionForAnalytics`, `HWModelDescriptionForAudio` and `HWModelDescriptionForPowerPerf`.
- `Round 5` note records the pre-fix state where `MG[HWModelDescriptionForCamera] = (null)` and `FigCaptureGetModelSpecificName() = (null)` until `/product/unique-model` was patched [DOC]. That patch is applied and working now; this is a different failure.

### 3.2 The device-family chain (`0x1b0e00438` .. `0x1b0e00f68`)

`x2` is the `CVAVideoPipelineDevice` enum passed to `+[CVAVideoPipelineLibrary videoPipelinePropertiesForDevice:]` at `0x1b0e004b0` (stub `0x1b804d2f0` → `videoPipelinePropertiesForDevice:`). The receiver is a `BWStreamingCVAFilterRenderer`-owned `CVAVideoPipelineProperties_Impl` instance created at `0x1b0e004b0..0x1b0e00508` and configured with color/disparity buffer geometry before the pipeline object is built at `0x1b0e006e4` (`portraitVideoPipelineWithProperties:commandQueue:notificationQueue:error:`, stub `0x1b8038b10`).

Comparisons are `-[NSString hasPrefix:]` for the short board names and `-[NSString isEqualToString:]` for some exact families. The complete compare-string set read from this method [BINARY]:

`N104 D42 D43 D79 J417 J418 J420 J421 D52g D53g D53p D54p J517 J518 J522 J523 D16 D17 D27 D28 D37 D38 D47 D48 V59 V159 D63 D64 D73 D74 D83 D84 D93 D94 T2030 C743 V53 V54 V57 D23 V63 V64 V64s V68 D49 J617 J620 J621 J618 J717 J720 J721 J718 J817 J820 J821 J818`

`D321`, `D331` and `D331p` are absent. A full-image string scan of the `24B156` `CMCapture` finds zero occurrences of any of those three names [BINARY]. Every unmatched path falls through to `0x1b0e00f68`, which builds the reason with `stringWithFormat:` and throws `NSInternalInconsistencyException` via `+[NSException exceptionWithName:reason:userInfo:]` [BINARY].

`zoomFactor` comes from `zoomCommandHandler` → `requestedZoomFactorWithoutFudge` (`0x1b0e00420`/`0x1b0e00424`) [BINARY]; `isFrontCamera` is `w21 == 2` (`0x1b0e00f68..0x1b0e00f6c`) [BINARY]. With `isFrontCamera: 0` and `zoomFactor 2.0` the device resolved a rear-wide stream at 2x.

### 3.3 `AppleCVAPhoto` device table

`initForVideoPipelineDevice:` (`0x25786f7e4`) iterates a 60-entry device table at `0x2578aa110` (`x22 = 8 … 0x1e8`) and builds a sorted map of pipeline descriptors [BINARY]. The enum values are plain small integers (`0`..`0x33`), and the table is indexed by enum, not by model name. No board/model string appears anywhere in `AppleCVAPhoto` [BINARY]. So `AppleCVAPhoto` cannot be the source of the miss by name: the miss is decided entirely in `CMCapture` before the call, and `CMCapture` never calls it with a `D331p`-derived enum because it throws first.

### 3.4 Platform resources and model-string tables

| Check | `22H390` | `24B156` (live) | Verdict |
| --- | --- | --- | --- |
| `CMCapture.framework/<board>/` | `D321`, `D331`, `D331p` present | only `D421`, `D431` on the OS volume; `D331p` supplied by the donor overlay | [BINARY] |
| `D331p/AVCaptureSession.plist` | md5 `aa812ff6…` | md5 `aa812ff6…` (donor overlay copy) | identical [BINARY] |
| `D331p/CameraSetup.plist` | md5 `5e56c8b3…` | md5 `5e56c8b3…` | identical [BINARY] |
| `AppleCVAPhoto.framework/Resources/g11p/*` | `functions`, `pipelines.desc`, `pipelines.g11p` | identical to the donor overlay | `diff -r` clean [BINARY] |
| `AppleCVAPhoto/Resources/cvadepth-iOS.metallib` | present | absent on the live volume | packaging gap, see §6 |
| `FigCaptureGetModelSpecificName()` compare families | supporting D321/D331 in the A12-era build | `D321`/`D331`/`D331p` gone | the defect |

The per-board plists are therefore **not** the problem: the `D331p` plist pair on the device is byte-identical to `22H390`'s. The DeviceTree is also not the problem: `hw.model`, `hw.target` and `mgask HWModelDescriptionForCamera` all report the correct `D331pAP`/`iPhone11,6` [LIVE], and `DeviceTreePatchPlan.deriveUniqueModel` derives `/product/unique-model` from the root `compatible[0]` with a strict suffix check [BINARY, repo source].

---

## 4. Why the Round 9 hypothesis list is now closed

| Round 9 candidate | Round 10 result |
| --- | --- |
| `modelSpecificName` is wrong (property drift) | **Rejected.** Live `D331pAP`; `FigCaptureGetModelSpecificName()` = `D331p`. [LIVE][BINARY] |
| Missing `g11p`/`metallib`/ANE resource | **Rejected for this crash.** The throw is in the family chain, before any pipeline object exists; `g11p` is byte-identical to `22H390`. [BINARY] |
| `CVAVideoPipelineProperties` returned nil for the enum | **Not the trigger.** `D331p` never reaches `videoPipelinePropertiesForDevice:`. [BINARY] |
| `N104` branch should catch `D331`/`D431` | **Rejected.** `hasPrefix:@"N104"` on `"D331p"` is false. [BINARY] |
| The 41-entry capability table being short | **Same family of defect, different table.** The Round 7 `RC-1` capability tables (`AVGQ*`/`CMGQ*`) and this renderer chain are separate `24B156` A12 deletions; both are fixed by adding the A12 entries. [BINARY][DOC] |

---

## 5. Proper long-term fix design

**Principle:** restore authentic `D331`/`D331p` support at the owning layer, with exact-build guards, without spoofing the model name and without copying `D431` values.

### 5.1 Recommended: extend the existing `24B156` `CMCapture` DSC resolver (`dsc-a12-camera-caps-cm`)

`Sources/Liter8Core/Resolvers/Userland/DyldSharedCacheA12CameraCapsResolver.swift` already owns the `CMCapture` `.13` subcache patch for the A12 capability tables, and already relocates entries into a verified zero tail with `dyld_cache_slide_info5` chaining and `CS_CodeDirectory` page-hash updates. The renderer chain is a second, independent A12 deletion in the same image, so it belongs in the same resolver as a new plan (for example `dsc-a12-camera-cva-cm`), not in a new mechanism.

What the plan should do, semantically:

1. **Locate the chain by structure, never by offset.** Anchor on the `FigCaptureGetModelSpecificName` caller (`bl` into `0x1b0a75cb4`) inside a method whose tail builds `stringWithFormat:` with the `"Failed to find CVAVideoPipelineDevice for modelSpecificName: %@..."` CFString and ends in `objc_exception_throw`. Require exactly one match. Recover the compare-string set by decoding each `adrp/add x2` pair, and fail unless it contains `N104`, `D42`, `D43` and does not already contain `D331`.
2. **Insert a `D331` test first**, as `hasPrefix:@"D331"`, choosing the enum the same way the neighbours do: rear `x2 = 0x12` at zoom < 4 and `x2 = 0x13` at zoom ≥ 4 (the `N104` branch uses `cinc x2, #0x12, eq` on `w21 == 2`), then the front variants. `D331p` matches `hasPrefix:@"D331"`, so one test covers `D331` and `D331p`.
3. **Validate the chosen enum is ≤ `0x33`** in `initForVideoPipelineDevice:`'s table, and verify against the real `AppleCVAPhoto` table that the descriptor for that enum exists. Fail closed if it does not.
4. **Prefer a code cave**: the chain already contains `b` branches into `0x1b0e004b0`, so a small added test block can be placed in verified `__TEXT` padding (or a zero tail) with a checked branch range, and the original first test retargeted to it. If no cave is available, patch a `hasPrefix:@"N104"` CFString's payload in place only if the required 4 bytes fit the existing object's length field, and update its page hash.
5. **Guard on the exact build**: verify `CMCapture` UUID `bfccb26a-7cc0-3ade-b061-279ff0f073b9`, the cache UUID `07EF4A9A-C939-3BEC-A8A7-0B100FE5813F`, the original instruction words at every patch site, and idempotency (accept only exact-original or exact-already-applied, as `GuardedPatchApplier` already does).
6. **Do not touch `AppleCVAPhoto`.** Its table is enum-indexed and has no model names, so no change is needed there for this path.

**Why not `DYLD_INTERPOSE` on `FigCaptureGetModelSpecificName`:** the caller is a single direct `bl` inside the same image, and `CMCapture` calls it directly 40+ times; interposing would change every model-specific decision in the process, including settings and ISP paths that should stay `D331p`. It is also a broad behavior change where a narrow one suffices. [INFER, from BINARY]

**Why not spoof `unique-model` to `N104AP`/`D431AP`:** `D431` advertises Ultra Wide and different ISP tunings, and `N104` is a different camera topology (Round 7 warning) [DOC]. It would break other subsystems that read the same property.

### 5.2 Alternative if a DSC patch is too invasive for one branch

A marker-gated `l8hybrid27` interpose on `+[CVAVideoPipelineLibrary videoPipelinePropertiesForDevice:]` that maps the enum the `D331p` board *should* have used is **not viable**, because the wrong enum never reaches the call: the throw happens first. The only shim-level alternative would be interposing `FigCaptureGetModelSpecificName` (rejected above) or catching the exception (it is not catchable in-process without an uncaught handler, and it would paper over the miss).

### 5.3 Regression checks after the fix

1. `launchctl list | grep cameracaptured` shows status `0`, and no new `cameracaptured-*.ips`.
2. Open Camera, switch rear 1x → 2x → 0.5x, enable a portrait/video-effects filter, close and reopen. Confirm no `NSInternalInconsistencyException` and no `CVAVideoPipelineDevice` log line.
3. Repeat on a reboot (the throw fires per capture-session creation, not once).
4. Confirm `D421`/`D431` behaviour is unchanged by the patch (the added test only matches `D331`).

---

## 6. Residual issues found (not this exception)

1. **`cvadepth-iOS.metallib` is missing on the live `24B156` volume.** `AppleCVAPhoto/Resources/g11p/pipelines.desc` references it [BINARY], `22H390` ships it [BINARY], and the live Resources directory has only `default.metallib`, `binaryArchive.g12p`, `g11p`, `.scube`s and the rgb transform maps [LIVE]. This would surface as a Metal-resource failure (`CVAPhotoExceptionMetalResourceUnavailable`) in a different path, and should be added to the `hybrid_board_assets.py` camera category as a `22H390` donor file. Unverified: whether the running `AppleCVAPhoto` actually loads it on this device.
2. **The `.ips` reports carry no exception reason** [LIVE]. Only the unified log has the string. Keeping the log archive copy is what made this round possible.

---

## 7. What could not be verified

- The `22H390` `CMCapture`/`AVFCapture` binaries could not be inspected: `22H390`'s System cryptex (`094-33029-046.dmg.aea`) is not decrypted and no `22H390` dyld shared cache is present locally [checked: `find` over `firmware-research`, `/private/tmp/l9/os22`]. So the claim "`22H390` supports `D331p` in this chain" is inferred from the `22H390` `CMCapture.framework/D331p` plist pair existing and from the A12 being a supported board, not read from `22H390` disassembly.
- The exact enum `22H390` assigns to `D331p` in this chain is unknown for the same reason. The design above fixes the enum by the neighbouring branches' semantics (rear wide `0x12`/`0x13`) and validates it against the `24B156` `AppleCVAPhoto` table, but the authentic `22H390` value cannot be read until the cryptex is decrypted.
- No hardware test was run: the fix is a design, not an implementation, and a camera session is a device-mutating check that was not authorized in this slice.

---

## 8. Summary

| Question | Answer |
| --- | --- |
| Exact `modelSpecificName` | `D331p` |
| Other fields | `isFrontCamera: 0`, `zoomFactor: 2.000000` |
| Dropped A12 or string drift? | **Dropped A12.** `24B156` `CMCapture` `BWStreamingCVAFilterRenderer` has no `D331` branch. |
| Where to fix | `Sources/Liter8Core/Resolvers/Userland/DyldSharedCacheA12CameraCapsResolver.swift`, new plan for the `CMCapture` `.13` subcache |
| What to change | Add a semantic `hasPrefix:@"D331"` test that selects the authentic rear/front enum, verified against the `AppleCVAPhoto` table, guarded by exact UUIDs and idempotent pre-images |
| Also needed | `cvadepth-iOS.metallib` in the board-assets camera category (separate, unverified issue) |

**Status: ISSUES** (the fix is designed but not implemented or hardware-tested; the `22H390` authentic enum could not be read).
