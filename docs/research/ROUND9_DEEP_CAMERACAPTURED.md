# Round 9 Phase 2.5 deep-dive: `r9-deep-cameracaptured`

- **Date:** 2026-12-21
- **Repo:** Liter8, `main`, head `289f2d7`
- **Agent:** research sub-agent (host-only static analysis)
- **Device class:** iPhone XS Max (`D331p`, A12 `T8020`), hybrid `24B156` (iOS 27.2.1) userland on the `22H390` kernel
- **Method:** `ipsw dyld extract` / `ipsw dsc disass` / `llvm-objdump` over the local `24B156` dyld shared cache, `otool`/`nm` on the extracted images, and the deployed donor overlay under `firmware-research/work-d331pap-hybrid27/hybrid-bundle/`. No device was contacted, no code was changed, no device-mutating step was run.
- **Builds on:** [`ROUND9_R8_FINDINGS.md`](ROUND9_R8_FINDINGS.md) §4a (verdict: exception thrown in `BWStreamingCVAFilterRenderer`, reason string not in the `.ips`).

Inputs: `24B156` DSC at `/Volumes/RaveB24B156.D421D431SystemCryptex/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e` (4,759 images, cache UUID `07EF4A9A-C939-3BEC-A8A7-0B100FE5813F`), `CMCapture` at base `0x1b0a63000`, `AppleCVAPhoto` at base `0x257859000`.

---

## 1. Headline answer

**The exception is not a missing bundle, Metal archive, ANE model or GPU capability. It is a `CVAVideoPipelineDevice` lookup miss inside `CMCapture`, raised because the `modelSpecificName` does not map to a device entry in the `24B156` `AppleCVAPhoto` device table.**

The throw is at `CMCapture` `-[BWStreamingCVAFilterRenderer prepareForRenderingWithParameters:inputVideoFormat:inputMediaPropertiesByAttachedMediaKey:] + 0xd04` (method `0x1b0e002b4`, throw block `0x1b0e00f68`, `bl _objc_exception_throw` at `0x1b0e00fb8`):

| Item | Value | Evidence |
| --- | --- | --- |
| Exception class | `NSInternalInconsistencyException` | `0x1b0e00f7c ldr x9, [x9, #0xbb0] ; _ptr._NSInternalInconsistencyException` |
| Raised via | `+[NSException exceptionWithName:reason:userInfo:]` (name, reason, `userInfo = nil`) | `0x1b0e00fb4 bl 0x1b8003b10` → `b _objc_msgSend` with `x1 = "exceptionWithName:reason:userInfo:"` |
| Reason format | `"Failed to find CVAVideoPipelineDevice for modelSpecificName: %@, isFrontCamera: %d, zoomFactor %f"` | `0x1b0e00f9c add x2, x2, #0xf28` |
| Reason built by | `+[NSString stringWithFormat:]` | `0x1b0e00fa0 bl 0x1b8005fb0` → `stringWithFormat:` |
| `%@` (x23) | `FigCaptureGetModelSpecificName()` | `0x1b0e00430 bl _FigCaptureGetModelSpecificName`, kept in `x23` |
| `%d` (`isFrontCamera`) | front-position test of the capture device | `0x1b0e00f68 cmp w21, #0x2; 0x1b0e00f6c cset w8, eq` (`w21` = device position, `2` = front) |
| `%f` (zoomFactor) | `requestedZoomFactorWithoutFudge` of the device's `zoomCommandHandler` | `0x1b804df50 zoomCommandHandler`, `0x1b803b960 requestedZoomFactorWithoutFudge`, `fcvt s8→d0` at `0x1b0e00f8c` |

Reaching the throw needs **all** of the following, which is why it fires only on some boots/streams:

1. A real video format (`x22 != 0`) and a real depth attached-media dictionary (`x20 != 0` from `inputMediaPropertiesByAttachedMediaKey[@"Depth"]`).
2. `-[BWStreamingCVAFilterRenderer …]` matching the previously prepared format (else the method re-prepares at `+0x400`).
3. `CVAVideoPipelineLibrary` resolving (`+[CVAVideoPipelineLibrary videoPipelinePropertiesForDevice:]` returns non-nil, else `cold.4` `"pipelineProperties != ((void *)0)"`).
4. `portraitVideoPipelineWithProperties:commandQueue:notificationQueue:error:` returning a pipeline (`_portraitVideoPipeline`, else `cold.3` at `0x1b0ff4190`, file line 493).
5. `_mattingBuffer` non-nil (`cold.2`, file line 514).
6. The `modelSpecificName` string falling through **every** device-family branch in the chain that starts at `+0x1fc` (`0x1b0e004b0`).

So the crash is downstream of Metal resource allocation: the Metal library, port and matte were all created successfully, and then the device table lookup failed.

---

## 2. Disassembly evidence

### 2.1 The throw block (`0x1b0e00f68` .. `0x1b0e00fb8`)

```text
0x1b0e00f68:  bf 0a 00 71   cmp      w21, #0x2
0x1b0e00f6c:  e8 17 9f 1a   cset     w8, eq
0x1b0e00f70:  49 97 17 d0   adrp     x9, 0x1e00ea000
0x1b0e00f74:  33 c5 40 f9   ldr      x19, [x9, #0x188]        ; _ptr.NSException
0x1b0e00f78:  49 97 17 b0   adrp     x9, 0x1e00e9000
0x1b0e00f7c:  29 d9 45 f9   ldr      x9, [x9, #0xbb0]        ; _ptr._NSInternalInconsistencyException
0x1b0e00f80:  34 01 40 f9   ldr      x20, [x9]
0x1b0e00f84:  a9 97 17 f0   adrp     x9, 0x1e00f7000
0x1b0e00f88:  20 31 46 f9   ldr      x0, [x9, #0xc60]        ; _ptr.NSString
0x1b0e00f8c:  00 c1 22 1e   fcvt     d0, s8
0x1b0e00f90:  e0 0b 00 fd   str      d0, [sp, #0x10]
0x1b0e00f94:  f7 23 00 a9   stp      x23, x8, [sp]
0x1b0e00f98:  a2 3d 1a 90   adrp     x2, 0x1e55b4000
0x1b0e00f9c:  42 a0 3c 91   add      x2, x2, #0xf28        ; "Failed to find CVAVideoPipelineDevice for modelSpecificName: %@, isFrontCamera: %d, zoomFactor %f"
0x1b0e00fa0:  04 14 c8 95   bl       0x1b8005fb0           ; -> _objc_msgSend(x0, "stringWithFormat:", x2, x23, x8, d0)
0x1b0e00fa4:  e3 03 00 aa   mov      x3, x0
0x1b0e00fa8:  e0 03 13 aa   mov      x0, x19
0x1b0e00fac:  e2 03 14 aa   mov      x2, x20
0x1b0e00fb0:  04 00 80 d2   mov      x4, #0
0x1b0e00fb4:  d7 0a c8 95   bl       0x1b8003b10           ; -> _objc_msgSend(x0, "exceptionWithName:reason:userInfo:", x2, x3, x4)
0x1b0e00fb8:  86 ee cc 95   bl       _objc_exception_throw_stub
```

Resolved stubs (each is a `adrp/add x1 ; b _objc_msgSend` island in the DSC):

```text
0x1b8005fb0:  add x1, x1, #0x8c5 ; stringWithFormat:
0x1b8003b10:  add x1, x1, #0xd11 ; exceptionWithName:reason:userInfo:
0x1b813c9d0:  _objc_exception_throw_stub  -> adrp x16, 0x180410000 ; add x16, x16, #0x338 ; _objc_exception_throw ; br x16
```

Offset arithmetic against the `.ips`:

```text
method entry        0x1b0e002b4
throw block         0x1b0e00f68   (+0xcb4)
_objc_exception_throw 0x1b0e00fb8 (+0xd04)
```

`ROUND9_R8_FINDINGS.md` §4a reports `+ 3336`. `3336 = 0xd08`, i.e. the return address after the `bl` (or a symbolication rounding of it), so the reported frame is this throw, not a different one.

### 2.2 The path that reaches it

`+0x1fc` = `0x1b0e004b0` is the single dispatch point where `x2` (an integer `CVAVideoPipelineDevice` enum) is handed to `+[CVAVideoPipelineLibrary videoPipelinePropertiesForDevice:]`. Nine sites branch back to it with a different `x2`:

| Branch site | Family matched on `FigCaptureGetModelSpecificName()` |
| --- | --- |
| `0x1b0e00454` | `N104` |
| `0x1b0e008e0` | `J417`/`J418` (`x2 = 0xa`) |
| `0x1b0e00910` | `J420`/`J421` (`x2 = 0xb`) |
| `0x1b0e00aac` | `D27`/`D28` (`x2 = 0x25` or `0x26`) |
| `0x1b0e00b8c` | `D37`/`D38` (`x2 = 0x2b` or `0x30`) |
| `0x1b0e00c04` | `D73`/`D74` (`x2 = 0x21`) |
| `0x1b0e00cbc` | `C743` (`x2 = 0x30`/`0x31`) |
| `0x1b0e00f20` | `J818`-family (`x2 = 0x2e`) |
| `0x1b0e00f64` | `J820`/`J821` (`x2 = 0x2f`) |

`FigCaptureGetModelSpecificName()` is a plain getter of a cached global (`0x1b0a75cb4`: `ldr x8, [x8, #0x258] ; cmn x8, #-1 ; b.ne ret ; … FigCaptureGetModelSpecificName.cold.1`), so it returns the board string, not a per-session value.

The comparisons are `-[NSString hasPrefix:]` (`0x1b8003e30`) or `-[NSString isEqualToString:]` (`0x1b8004560`). Notably `D331` and `D331p` appear **nowhere** in the compare list: the list contains `D16 D17 D23 D27 D28 D37 D38 D42 D43 D47 D48 D49 D52g D53g D53p D54p D63 D64 D73 D74 D79 D83 D84 D93 D94 J417 J418 J420 J421 J517 J518 J522 J523 J617 J618 J620 J621 J717 J718 J720 J721 J817 J818 J820 J821 N104 T2030 V53 V54 V57 V59 V63 V64 V64s V68 C743`, i.e. exactly the device-family short names the `24B156` `CMCapture` knows. `D331`/`D431` are `N104`-class phones and are expected to match the `N104` branch, so a working `modelSpecificName` must begin with `N104` (or one of the string-equal families) to avoid the throw.

### 2.3 What happens next on the success path

`0x1b0e004b0` … `0x1b0e006ec` builds the pipeline. Confirmed selectors (each resolved from its DSC stub island):

```text
setColorPixelBufferWidth:   setColorPixelBufferHeight:
setAlphaMattePixelBufferWidth:   setAlphaMattePixelBufferHeight:
setInputDisparityPixelBufferWidth:   setInputDisparityPixelBufferHeight:
setInputDisparityPixelBufferPixelFormat:
setInputToOutputDisparityPixelBufferRotation:
setIsFixedFocus:
setColorPixelBufferFocalLength_mm:   setColorPixelBufferPixelSize_um:   setColorPixelBufferFocalRatio:
outputDisparityPixelBufferWidth   outputDisparityPixelBufferHeight
isBravoVariant   inputToOutputDisparityPixelBufferRotation
portraitVideoPipelineWithProperties:commandQueue:notificationQueue:error:
```

then `_portraitVideoPipeline` is stored at `[x19, #0x60]` and checked (`0x1b0e006f0 cbz → cold.3`). The properties object it configures is `CVAVideoPipelineProperties_Impl`, created by `+[CVAVideoPipelineLibrary videoPipelinePropertiesForDevice:]`:

```text
AppleCVAPhoto 0x25785ce98  +[CVAVideoPipelineLibrary videoPipelinePropertiesForDevice:]
0x25785ceb0:  ldr x0, [x8, #0x9a0] ; __got.class_CVAVideoPipelineProperties_Impl
0x25785ceb4:  bl  _objc_alloc_stub
0x25785ceb8:  mov x2, x19
0x25785cebc:  bl  0x258076350            ; -> _objc_msgSend(x0, "initForVideoPipelineDevice:", x2)
```

`0x258076350` is the stub island for `initForVideoPipelineDevice:` (`add x1, x1, #0x944 ; initForVideoPipelineDevice:`). That initializer is `AppleCVAPhoto` `0x25786f7e4`, a very large function that reads `CVAPreferenceManager` defaults through `-(id)objectForKeyedSubscript:` and validates them, and it logs `"No value for parameter %@"` / `"No parameterDefaultValues for parameter %@"` / `"Unknown parameter type"` on a missing parameter (it does not throw for those). Its inputs come from the `g11p` pipeline descriptor staged by the board-asset plan (`AppleCVAPhoto.framework/Resources/g11p/{functions,pipelines.desc,pipelines.g11p}`, present in the donor overlay, `pipelines.g11p` SHA-256 `9aa5a8b733af8de9302df21b745f213e4b7d09ed368510f6e98bb5b25b34e812`) and from `24B156` `AppleCVAPhoto.framework/Resources/default.metallib`.

`-[CVAVideoPipelineProperties_Impl validateWithError:]` (`0x2578767d8`) is the other guard layer: it asserts aspect-ratio equality of input/output disparity buffers (`"Input/output disparity pixel buffers must have the same aspect ratio: %zu x %zu != %zu x %zu"`), `"outputDisparityPixelBufferWidth not in [2 + depthPixelBufferXReplication, inf)"` and the height equivalent, and reports through `NSError` (`NSOSStatusErrorDomain`, code `0xffffa689` = `-22903`) rather than throwing. Those errors surface as the pipeline `error` out-parameter, which `CMCapture` turns into `cold.3`, not into the `NSInternalInconsistencyException` seen in the `.ips`.

### 2.4 The cold paths (asserts, not the exception)

`CMCapture` `0x1b0ff40d8`..`0x1b0ff4238` hold `cold.1`..`cold.5`, all `FigDebugAssert3` calls:

| Cold path | Assert string | File line |
| --- | --- | --- |
| `cold.1` | `inputVideoFormat != ((void *)0)` | 402 |
| `cold.2` | `_mattingBuffer != ((void*)0)` | 514 |
| `cold.3` | `_portraitVideoPipeline != ((void *)0)` | 493 |
| `cold.4` | `pipelineProperties != ((void *)0)` | 416 |
| `cold.5` | `( _depthDataSource != BWStreamingCVAFilterRendererDepthDataSourceDisparity ) \|\| ( inputDepthFormat != ((void *)0) )` | 403 |

The `.ips` shows `objc_exception_throw`, not a `FigDebugAssert` abort, so the failing path is the device-table throw, not one of these.

---

## 3. Is `scripts/hybrid_board_assets.py` / `hybrid_rootfs.py` missing a resource?

**No resource needed by this code path is missing, and no ANE/GPU capability is required.**

| Candidate | Verdict | Evidence |
| --- | --- | --- |
| `AppleCVAPhoto.framework/Resources/g11p` (pipelines) | Present | donor overlay has `functions` (295,616 B), `pipelines.desc` (16,860 B), `pipelines.g11p` (290,134 B); `hybrid_board_assets.py:115` lists it |
| `AppleCVAPhoto.framework/Resources/default.metallib` (+ `.scube`s, `binaryArchive.g12p`) | Present | `24B156` OS volume ships them; they are not donor-overlaid and `24B156` `AppleCVAPhoto` is the running image |
| `VideoProcessors/DisparityV3.bundle` | Complete | `Info.plist` (`CFBundleExecutable = DisparityV3`), `default.metallib` (`155,084` B, `cd67b500…`), `_CodeSignature`, `g11p/{functions,pipelines.desc,pipelines.g11p}` |
| `VideoProcessors/UB.bundle` | Complete | `Info.plist` (`CFBundleExecutable = UB`), `default.metallib` (`1,377,516` B, `d3558287…`), `_CodeSignature`, `g11p/*` |
| `CVA*` bundle / Metal archive | None exists to miss | `ipsw dyld image` over all 4,759 `24B156` images lists no `CVA*` image; `AppleCVAPhoto` is the whole CVA implementation in the cache |
| ANE / `H11` model | Not involved | the throwing method touches only `CVAVideoPipelineLibrary`, `BWVideoFormat`, `BWPixelBufferPool`, `CVPixelBufferCreate`; no Espresso/ANE call appears in `0x1b0e002b4`..`0x1b0e00fb8` |
| GPU family | Not the discriminator | `g11p` pipelines are already loaded by `newPipelineLibraryWithFilePath:` per Round 6; the throw happens after Metal objects exist |

One genuine packaging gap exists, but it is **not** this crash: `AppleCVAPhoto.framework/Resources/` is only overlaid as `g11p/`. The `g11p/pipelines.desc` references `cvadepth-iOS.metallib`, and the only copy of that string in the cache is `CoreFoundation` `0x180aa8013`; the `Resources` directory in `24B156` has `default.metallib` but no `cvadepth-iOS.metallib`, while the donor `g11p` descriptor asks for it. If that file exists in `22H390`, a missing `cvadepth-iOS.metallib` would be a Metal-resource failure (`CVAPhotoExceptionMetalResourceUnavailable`, "Metal resource allocation failed!"), which is a different, earlier failure than the observed exception.

---

## 4. Why it fires on this device

`FigCaptureGetModelSpecificName()` returns the board-derived name (`<board>` from `/product/unique-model`, e.g. `D331p`) plus a phone-class suffix, e.g. `D331pAP`-derived `N104AP` for iPhone 11-class boards. The `N104` branch is the first test (`0x1b0e00438`..`0x1b0e00454`):

```text
0x1b0e00438:  adrp x2, 0x1e559f000
0x1b0e0043c:  add  x2, x2, #0x148      ; "N104"
0x1b0e00440:  bl   0x1b8003e30        ; -[NSString hasPrefix:]
0x1b0e00444:  cbz  w0, 0x1b0e00458    ; not N104 -> try "D42"
0x1b0e00448:  cmp  w21, #0x2
0x1b0e0044c:  mov  w8, #0x12
0x1b0e00450:  cinc x2, x8, eq          ; 0x12 (rear) / 0x13 (front)
0x1b0e00454:  b    loc_1b0e004b0
```

Because the name is `N104`-prefixed for every iPhone 11-class board (`D321`, `D331`, `D421`, `D431`), the mapping is name-based, not board-based. The throw therefore needs the name to be non-`N104` **and** to fail every later family test, which on a correctly named device should not happen. That points at the `modelSpecificName` value itself (from `/product/unique-model` via MobileGestalt), the `zoomFactor`/position inputs, or a `CVAVideoPipelineProperties` init that returned nil properties for the requested device enum. It does not point at a missing file.

`ROUND9_R8_FINDINGS.md` §4a reports `l8hybrid27.dylib` loaded in the crashing process and this analysis shows no `l8` frame in the stack; the model-specific name is exactly what an `l8hybrid27` interpose around MobileGestalt could alter, which makes the captured reason string (section 5) the decisive datum.

---

## 5. Smallest discriminating test

1. In an `l8hybrid27`-filtered shim for `cameracaptured` only, install an `NSUncaughtExceptionHandler` that logs `name`, `reason` and `callStackSymbols` before the default terminate. One camera session with a filter (Portrait or the video-effects filter) reproduces the throw and prints the exact `modelSpecificName`, `isFrontCamera` and `zoomFactor`.
2. Compare the printed `modelSpecificName` with `cam_mg_probe` `MG[HWModelDescriptionForCamera]` and `FigCaptureGetModelSpecificName()` on the same boot. If they differ, the defect is in the name source (hybrid DeviceTree/MobileGestalt), not in `AppleCVAPhoto`.
3. If the name is correct but the throw still happens, log `x2` at `0x1b0e004b0` (the device enum) and the return value of `initForVideoPipelineDevice:`; a nil properties object for a valid enum would put the defect in `AppleCVAPhoto`'s device table for that enum.
4. Regression check after any fix: `launchctl list | grep cameracaptured` shows status `0` and no new `cameracaptured-*.ips` after opening Camera with a filter and after a FaceTime-style video session.

---

## 6. What could not be verified

- The live `.ips` files are not in this repo or the local firmware-research tree, so the reported `+3336` could only be mapped arithmetically to `+0xd04`/`+0xcb4`; the exception `name`/`reason` are still not recorded anywhere.
- The exact `modelSpecificName` on the crashing boot is unknown; no device was contacted in this slice.
- Whether `cvadepth-iOS.metallib` exists in `22H390` `AppleCVAPhoto.framework/Resources` could not be checked: the `22H390` System DMG is an encrypted AEA volume with no key available locally.
- The `0x1b0a98b10` `OUTLINED_FUNCTION_0`/`_1` helpers in the cold paths decode as the `FigDebugAssert` machinery (`"%s assert: \"%s\" at %s (%s:%d) - %s%s(err=%d)"`), but this `ipsw` build failed to resolve several `0x1b80…`-range stub islands on the first pass, so individual stub names were recovered one by one (all quoted ones are confirmed).

BLOCKED
