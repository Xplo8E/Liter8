# Hybrid iOS 27.2.1 (`24B156`) on `22H390` A12 (`iPhone11,6` / `d331pap`) — Round 6 Phase 1: Screen Recording & Hardware Video Encoding (`AppleAVE2`)

Date: 2026-12-19  
Owner: `screen-recording-av`  
Scope: Phase 1 live + binary root-cause investigation for screen recording failing with `"Failed due to asset writer in wrong state"` (`Thất bại do trình ghi nội dung ở sai trạng thái`, `RPRecordingErrorFailedAssetWriterInWrongState = -5825`), plus shared hardware video encoder / `AVAssetWriter` / audio cross-dependency audit.  
Status: **Root cause confirmed on live hardware and in kernel/userland binaries.** No shared source files modified (Phase 1 research only).

---

## 1. Executive Summary

| Finding | Primary Evidence | Shared Impact |
| --- | --- | --- |
| **Confirmed P0 root cause: `AppleAVE2UserClient` kernel ↔ userland ABI break** | Round 4 missed selectors `0..4` (`IO_Open`, `IO_Close`, `IO_Config`, `IO_Prepare`, `IO_Start`) because their struct sizes exceeded the scanner bound. All three encoder session setup selectors (`sel=1` `IO_Open`, `sel=4` `IO_Prepare`, `sel=5` `IO_Start`) changed struct sizes between `22H390` and `24B156`. Live `avw_probe` shows **`24B156` `ave.videoencoder` (`AppleAVE2-913.64.1`) fails `AVE_UC_Open` with `0xe00002c2` (`kIOReturnBadArgument`) for BOTH H.264 (`avc1`) AND HEVC (`hvc1`).** Live `ave_sel_probe` directly against `AppleAVE2Driver` confirms `sel=1/4/5` reject `24B156` sizes with `0xe00002c2` while accepting `22H390` sizes into the handlers (`0xe0000001` / `0xe00002d9`). | **100% shared with `camera-isp-video`** (explains Camera video recording freezing/producing unusable `.mov` files when encoding hardware HEVC/AVC) and all hardware video encoders (CapCut, TikTok, Discord, Photos edits, WebRTC). |
| **Exact mechanism of `"Failed due to asset writer in wrong state"` (`-5825`)** | In `replayd` (`-[RPMovieWriter finishWritingWithHandler:]_block_invoke`, `0x10000caa8..0x10000cc84`), when `[assetWriter status] != 1` (`AVAssetWriterStatusWriting`), it logs `"asset writer in INCORRECT state, failing to save file"` and returns `NSError` code `-0x16c1` (**`-5825` = `RPRecordingErrorFailedAssetWriterInWrongState`**). In live `avw_probe`, `AVAssetWriter` with `AVVideoCodecTypeHEVC` (both with and without audio) immediately hits `-12902` (`kVTParameterErr`) from `videocodecd` → `AVE_UC_Open` `0xe00002c2`, transitioning `assetWriter.status` to `3` (`AVAssetWriterStatusFailed`). H.264 only appeared to succeed in `avw_probe` because `VideoToolbox` silently fell back to software H.264 after `AVE_Plugin_AVC_CreateInstance` failed with `0xe00002c2`. | Explains why `AVAssetWriter` transitions to `Failed` even with zero audio errors. |
| **Clean userland-pairing insight (and crucial DSC catch)** | `/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle` (`22H390`, `1,543,184` B, `arm64e`, unmodified) is the exact matched userland half for `22H390` `AppleAVE2Driver`, and live `dlopen` on `24B156` succeeded with **zero missing symbols** (all 14 `CMCaptureCore` + 213 `VideoToolbox` + `CoreMedia`/`CoreVideo`/`IOKit`/`IOSurface` imports resolved). **Critical catch:** `24B156` `VideoToolbox` dynamically loads **`/System/Library/VideoCodecs/ave.videoencoder`** (virtual image inside the `24B156` Cryptex `dyld_shared_cache`, `access() == -1`), NOT `/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle` (`access() == 0`). Replacing only the `.bundle` on disk will NOT take effect unless `videocodecd` / `VideoToolbox` is redirected to the `22H390` `AppleVideoEncoder` binary. | Also found sibling `/System/Library/Video/Plug-Ins/AppleMCTF.bundle` in `22H390` (`662,704` B), which directly opens `AppleAVE2Driver` (`AppleAVEVA_InitSettings`); check for camera MCTF / video processing compatibility. |
| **Audio cross-dependency** | During `avw_probe`, `audiomxd` logged 6× `AQMEIO_HAL.cpp:1603 Error -1 (-1) getting output port ID` and `Malformed MDESupportedProtocols type, must be of type dictionary in plist` (even though Round 5 patched `VirtualAudio` `c07ad28d...` and deployed all 298 `D331p` board assets). `replayd` configures `AVAudioSession` (`PlayAndRecord`/`Record`) and `newAudioTapForSystemAudioCapture` (`_audioInput1`/`_audioInput2`), so any residual `audiomxd`/`VirtualAudio` issue must be re-tested after `AppleAVE2` is restored. | Direct cross-dependency with `audio-playback-capture`. |

---

## 2. Live Device Evidence (`iPhone11,6` / `d331pap`, Round 5 1339-record `boot-hybrid-sep`)

### 2.1 Active State Verification
- `work-d331pap-hybrid27/patch-records/boot-kernel.json`: `1339` records (includes `kernel.hybrid-iosurface: 85`, `kernel.hybrid-iosurface-shared: 76`, `kernel.hybrid-iogpu`, `kernel.hybrid-iomfb`, `kernel.hybrid-vm-flags`, etc.). No `AppleAVE2` kernel patches exist.
- `work-d331pap-hybrid27/hybrid-bundle/hybrid-overlay-manifest.json`: `boardAssets: {board: "D331p", gpu: "g11p", missingCount: 298, totalMissingBytes: 24011950}` and `virtualaudio_compat` (`Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio`, SHA-256 `c07ad28d...82f0`).
- Running daemons confirmed: `replayd` (pid `463`, `user/501/com.apple.replayd`), `videocodecd` (pid `7986`, `user/501/com.apple.videocodecd`), `mediaplaybackd` (pid `515`), `audiomxd` (pid `143`), `cameracaptured` (pid `70`).
- `ioreg -r -c AppleAVE2Driver`: matched and active (`H264EncoderCanDo4k30 = Yes`, `H264EncoderCanDo1080p60 = Yes`, `H264EncoderCanDo444 = Yes`, `H264EncoderCanDo422 = Yes`, `HEVCEncoderCanDo4k60 = Yes`, `HEVCEncoderCanDo4k30 = Yes`).
- `device/launchdhook/lhook.c`: neither `videocodecd` nor `replayd` is in `kHardDeny`, `kSetuidDeny`, or `kDefaultDeny`, so `l8hybrid27.dylib` loads into both when the hybrid marker is active (`/.liter8-hybrid27` and `$JB/.liter8-hybrid27` both exist).

### 2.2 Live `VTCompressionSession` + `AVAssetWriter` Probe (`avw_probe`)

A temporary `arm64e` probe (removed after run; `$JB/var/tmp/` verified `CLEAN`) exercised hardware-required `VTCompressionSession` and `AVAssetWriter` with `IOSurface`-backed `CVPixelBuffer`s (`420f`, `420v`, `32BGRA`):

| Test | Result | Notes |
| --- | --- | --- |
| `VT H264_420f_HW 640x480` | `Create=0`, `Complete=0 ok=5 err=0` | **False pass (SW fallback):** `videocodecd` first failed `AVE_UC_Open` with `0xe00002c2` (`AVE_Plugin_AVC_CreateInstance Exit ... -1001 -12902`), then fell back to SW H.264. |
| `VT H264_420v_HW 640x480` | `Create=0`, `Complete=0 ok=5 err=0` | Same SW fallback after `AVE_UC_Open` `0xe00002c2`. |
| `VT H264_BGRA_HW 640x480` | `Create=0`, `Complete=0 ok=5 err=0` | Same SW fallback. |
| `VT H264_1242x2688_HW 1242x2688` | `Create=0`, `Complete=0 ok=5 err=0` | Same SW fallback. |
| **`VT HEVC_420f_HW 640x480`** | `Create=0`, **`5× VT cb -12902`**, `Complete=-12782 ok=0 err=5` | No SW fallback; every frame fails. |
| **`VT HEVC_BGRA_HW 640x480`** | `Create=0`, **`5× VT cb -12902`**, `Complete=-12782 ok=0 err=5` | No SW fallback. |
| `AVW h264_mp4_noaudio` | `startWriting=1`, `finish status=2 fileSize=3387` | SW H.264 fallback. |
| `AVW h264_mp4_audio` (AAC) | `startWriting=1`, `finish status=2 fileSize=4029` | `AVAssetWriter` AAC muxing works cleanly. |
| `AVW h264_mov_bgra_noaudio` | `startWriting=1`, `finish status=2 fileSize=3564` | SW H.264 fallback. |
| **`AVW hevc_mov_noaudio`** | `startWriting=1`, **`appendVideo[1] FAILED status=3 err=-11800 / NSOSStatus -12902`**, `fileSize=0` | `AVAssetWriter` transitions to `Failed (3)`. |
| **`AVW hevc_mov_audio`** (AAC) | `startWriting=1`, **`appendVideo[1] FAILED status=3 err=-11800 / NSOSStatus -12902`**, `fileSize=0` | Fails identically **with or without audio**. |

**Matching `idevicesyslog` (`avw_probe_syslog.log`, 13,436 lines):**
```text
videocodecd(ave.videoencoder)[7986] <Notice>: ... AVE : Compiled AppleAVE2-913.64.1 on Oct 13 2026 21:06:10
videocodecd(ave.videoencoder)[7986] <Notice>: ... AVE INFO: AVE_Plugin_AVC_CreateInstance Enter 1635148593 ...
videocodecd(ave.videoencoder)[7986] <Notice>: ... AVE ERR: AVE_UC_Open:177 ret == 0 | fail to open client 0x2f1b 0x16aead628 0x16aead5f0 0xe00002c2
videocodecd(ave.videoencoder)[7986] <Notice>: ... AVE ERR: AVE_Plugin_AVC_CreateInstance Exit ... -1001 -12902
...
videocodecd(ave.videoencoder)[7986] <Notice>: ... AVE INFO: AVE_Plugin_HEVC_CreateInstance Enter 1752589105 ...
videocodecd(ave.videoencoder)[7986] <Notice>: ... AVE ERR: AVE_UC_Open:177 ret == 0 | fail to open client 0x6013 0x16af39758 0x16af39720 0xe00002c2
videocodecd(ave.videoencoder)[7986] <Notice>: ... AVE ERR: AVE_Plugin_HEVC_CreateInstance Exit ... -1001 -12902
videocodecd(VideoProcessing)[7986] <Notice>: PT: Usage = 0, Error -12902 opening real passthrough hvc1' codec!
```

Also captured during `avw_probe` (relevant to `audio-playback-capture` and `mediaplaybackd`):
```text
audiomxd(AudioToolbox)[143] <Error>: AQMEIO_HAL.cpp:1603 Error -1 (-1) getting output port ID    (6x)
audiomxd(MediaExperience)[143] <Error>: -CMSessionMgr- cmsCopySupportedMDEProtocolsToSession_block_invoke: Malformed MDESupportedProtocols type, must be of type dictionary in plist
mediaplaybackd(MediaToolbox)[515] <Error>: <<<< FigAssetWriter >>>> signalled err=-12785 at <>:793    (5x, paired with -12902)
```

### 2.3 Live `AppleAVE2UserClient` Selector Probe (`ave_sel_probe`)

Direct `IOServiceOpen("AppleAVE2Driver", ..., type=0, &conn)` succeeded (`kr=0`), confirming `IOConnectCallStructMethod` dispatch size enforcement on the live `22H390` kernel:

| Selector | Name | `22H390` `(bi, bo)` → live `kr` | `24B156` `(bi, bo)` → live `kr` |
| ---: | --- | --- | --- |
| `1` | `IO_Open` | `(0x6e0, 0x28)` → **`0xe0000001`** (`kIOReturnError`, passed size check!) | `(0x768, 0x38)` → **`0xe00002c2`** (`kIOReturnBadArgument`, rejected!) |
| `4` | `IO_Prepare` | `(0x2dff0, 0x20)` → **`0xe00002d9`** (`kIOReturnNotOpen`, passed size check!) | `(0x12c10, 0x20)` → **`0xe00002c2`** (`kIOReturnBadArgument`, rejected!) |
| `5` | `IO_Start` | `(0x2dff0, 0x2d0)` → **`0xe00002d9`** (`kIOReturnNotOpen`, passed size check!) | `(0x12c20, 0x150)` → **`0xe00002c2`** (`kIOReturnBadArgument`, rejected!) |

Note: `22H390` `AppleVideoEncoder` confirms selectors are **1-indexed** (`IO_Open=1`, `IO_Close=2`, `IO_Config=3`, `IO_Prepare=4`, `IO_Start=5`, `IO_Stop=6`, `IO_Process=7`, `IO_Complete=8`, `IO_Flush=9`, `IO_Reset=10`).

### 2.4 Live `22H390` `AppleVideoEncoder` `dlopen` & `24B156` `ave.videoencoder` Symbol Probes

- `ave22_probe` / `ave22_probe2` (with temporary copy of unmodified `22H390` `/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/AppleVideoEncoder`, `1,543,184` B, SHA-256 `286a54da1de37f51fc78b5cca0bf93f5ba6c0bf39af85d95b7959eebb0596086`):
  - `dlopen(..., RTLD_NOW | RTLD_LOCAL)` **succeeded** (`0` unresolved symbols across `CMCaptureCore` [14], `VideoToolbox` [213], `CoreVideo` [69], `CoreMedia` [39], `CoreFoundation` [64], `IOSurface` [29], `IOKit` [10], `libSystem` [75], `libc++` [20], `libobjc` [4], `Foundation` [1]).
  - Exports: `AVE_Plugin_AVC_CreateInstance`, `AVE_Plugin_HEVC_CreateInstance`, `AVE_VT_OF_CreateInstance`, `H264H9EncoderRegister`, `H9EncoderRegister`, `AVE_DEBUG_H264SetCallback`, `AVE_DEBUG_SetCallback`, `AVE_RemoteSession_H264SetCallback`, `AVE_RemoteSession_HEVCSetCallback`.
  - Calling `H264H9EncoderRegister()` and `H9EncoderRegister()` cleanly registered `com.apple.videotoolbox.videoencoder.h264` and `com.apple.videotoolbox.videoencoder.hevc` in-process (`VTCopyVideoEncoderList` returned 9 encoders). However, `VTCompressionSessionCreate` still routed over XPC to `videocodecd`, which loaded **`24B156`'s `/System/Library/VideoCodecs/ave.videoencoder`** from DSC.
- `ave22_probe2` `_dyld_image_name` dump proved `/System/Library/VideoCodecs/ave.videoencoder` is **not loaded until `VTCopyVideoEncoderList()` runs** (`IMG[456]` appeared only after `VTCopyVideoEncoderList()`), confirming dynamic load at runtime.
- `ave24_syms`:
  - `dlopen("/System/Library/VideoCodecs/ave.videoencoder", RTLD_LAZY)` succeeded (`access() == -1`, confirming DSC virtual image).
  - `24B156` `ave.videoencoder` exports `AVEEncoderRegister` and `AVE_Plugin_AVC_CreateInstance` (`H264H9EncoderRegister == 0x0`, `H9EncoderRegister == 0x0`, `AVE_Plugin_HEVC_CreateInstance == 0x0`, `AVE_Plugin_AV1_CreateInstance == 0x0`, `AVE_Plugin_OF_CreateInstance == 0x0`, `AVE_Plugin_GGM_CreateInstance == 0x0`).
  - `access("/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/AppleVideoEncoder", F_OK) == 0` (on-disk `24B156` bundle exists, `2,792,128` B, though unused by `VideoToolbox` when DSC image `/System/Library/VideoCodecs/ave.videoencoder` is present).

All temporary probes were removed from `$JB/var/tmp/` (`CLEAN`) and all `iproxy 2245` processes terminated.

---

## 3. Binary Analysis (`22H390` vs `24B156`)

### 3.1 Full `AppleAVE2UserClient` Dispatch Table (`IOExternalMethodDispatch`)

- `22H390` `com.apple.driver.AppleAVE2` (`__DATA_CONST.__const @ fo=0xaf52a0`, `stride=24`, 15 entries)
- `24B156` `com.apple.driver.AppleAVE2` (`__DATA_CONST.__const @ fo=0xd15a08`, `stride=40`, 15 entries)

| Selector | Handler | `22H390` `(si, bi, so, bo)` | `24B156` `(si, bi, so, bo)` | Status |
| ---: | --- | --- | --- | --- |
| `1` | `IO_Open` | `(0, 0x6e0, 0, 0x28)` | `(0, 0x768, 0, 0x38)` | **ABI break (`+0x88` in, `+0x10` out)** |
| `2` | `IO_Close` | `(0, 0x28, 0, 0x20)` | `(0, 0x28, 0, 0x20)` | Same size (inner field parity not yet exhaustively diffed) |
| `3` | `IO_Config` | `(0, 0x38, 0, 0x20)` | `(0, 0x38, 0, 0x20)` | Same size (inner field parity not yet exhaustively diffed) |
| `4` | `IO_Prepare` | `(0, 0x2dff0, 0, 0x20)` | `(0, 0x12c10, 0, 0x20)` | **ABI break (`-0x1b3e0` in = `188,400` → `76,816` B)** |
| `5` | `IO_Start` | `(0, 0x2dff0, 0, 0x2d0)` | `(0, 0x12c20, 0, 0x150)` | **ABI break (`-0x1b3d0` in, `-0x180` out)** |
| `6..10` | `IO_Stop`, `IO_Process`, `IO_Complete`, `IO_Flush`, `IO_Reset` | `(0, 0x30, 0, 0x20)` | `(0, 0x30, 0, 0x20)` | Same size (inner field parity not yet exhaustively diffed) |
| `11..15` | `IO_Print`, `IO_PowerOn`, `IO_PowerOff`, `IO_StartUp`, `IO_ShutDown` | `(0, 0, 0, 0)` | `(0, 0, 0, 0)` | Identical |

Specific `IO_Open` layout delta observed in disassembly (`22H390 @ fo=0x19b5804` vs `24B156 @ fo=0x1575f54`):
- `AVE_LogConfig_Apply`: `22H390` `0x88b3ea0` reads `[0x40..0x5c7]` (`0x588` B, with `uint8_t reset` at `+0x04`, `orMask` at `+0x08`, `bicMask` at `+0x10`, `flags` at `+0x48`, `int32_t` at `+0x568`); `24B156` `0x8401b74` reads `[0x38..0x64f]` (`0x618` B, `uint32_t reset` at `+0x08`, `orMask` at `+0x10`, `bicMask` at `+0x18`, `flags` at `+0x54`).
- Trailing fields shifted exactly **`+0x88`**: `[0x5c8]→[0x650]` (`uint64_t`), `[0x5d0..0x6d7]→[0x658..0x75f]` (`0x108` B), `[0x6d8]→[0x760]` (`uint32_t`).
- Output struct grew **`+0x10`**: `22H390` writes `[0x00..0x17]` echo + `[0x18]` `ret` + `[0x20]` `uint32_t` (`0x28` B); `24B156` additionally writes `[0x28]` `uint64_t` (`ldr x0, [x0, #0x28]`) and `[0x30]` `uint32_t` (`ldr w0, [x0, #0x14]`) (`0x38` B).

*(Note: `AppleM2ScalerCSCDriver` 13-entry dispatch table @ `stride=48` has identical `(si, bi, so, bo)` between `22H390` `0xbda648` and `24B156` `0xe46288`.)*

### 3.2 `replayd` Asset Writer State Machine & Codec Selection

Disassembly of live `24B156` `/usr/libexec/replayd` (`1.4 MB`, `arm64e`):
- `-[RPMovieWriter finishWritingWithHandler:]_block_invoke` (`0x10000ca80..0x10000cc98`):
  - Checks `didProcessFirstSample` (`0x1000c1ec0`), then reads `[self.assetWriter status]` (`0x1000cbce0`).
  - If `status != 1` (`AVAssetWriterStatusWriting`), logs `"asset writer in INCORRECT state, failing to save file"` (`0x1000ae1e8`) and completes with `[NSError _rpUserErrorForCode:-5825 userInfo:nil]` (`mov x2, #-0x16c1` at `0x10000cc5c`, **`RPRecordingErrorFailedAssetWriterInWrongState`** in `iPhoneOS27.0.sdk/ReplayKit.framework/Headers/RPError.h:41`).
  - If `status == 3` (`AVAssetWriterStatusFailed`) at the post-finish check (`0x10000cf8c`), returns `-0x16bf` (`-5823`, `RPRecordingErrorFailedAssetWriterFailedToSave`).
- Codec selection (`0x1000761d0..0x100076204`, `0x10008d87c..0x10008d8b0`):
  - Queries `[[... sharedInstance] replayKitScreenRecordingHEVC]` (`0x1000c73a0`) and selects `AVVideoCodecTypeHEVC` when non-zero (else `AVVideoCodecTypeH264`).
  - In `-[RPMovieWriter createVideoCompressionSettings]` (`0x10000f0d0..0x10000f148`), sets `AVVideoProfileLevelH264HighAutoLevel` for H.264 or `kVTProfileLevel_HEVC_Main_AutoLevel` / `Main10_AutoLevel` for HEVC.
  - Because `AppleAVE2` fails `AVE_UC_Open` for **both** AVC and HEVC, HEVC recordings fail outright with `-12902` → `AVAssetWriterStatusFailed (3)` → `RPRecordingErrorFailedAssetWriterInWrongState (-5825)`.
- Audio integration in `replayd`:
  - `RPMovieWriter` maintains `_audioInput1` and `_audioInput2` (`dispatchedAppendAudio1SampleBuffer:`, `dispatchedAppendAudio2SampleBuffer:convertHQLRMono:`, `audioOutputSettingsForCodec:audioChannelLayout:`).
  - `RPCaptureManager` / `SCMicAudioCaptureSession` configure `AVAudioSessionCategoryPlayAndRecord` / `Record`; `SCAudioCaptureSession` uses `newAudioTapForSystemAudioCapture:...`.
  - No evidence yet proves whether `replayd`'s audio capture itself succeeds or fails once `AppleAVE2` is restored — must be verified on hardware after fixing `AppleAVE2`.

---

## 4. Proposed Architectural Fix (Phase 2)

### Why Userland Pairing Beats a Kernel `AppleAVE2` Trampoline
- **Rejected alternative (kernel shim):** Bridging `AppleAVE2UserClient` in the kernel would require reverse-engineering and translating **`188,400`-byte (`0x2dff0`)** `IO_Prepare` and `IO_Start` hardware-config structs (plus `0x2d0`-byte output structs and any hidden field changes in `IO_Close`/`IO_Config`/`IO_Process`/`IO_Complete`/`IO_Flush`/`IO_Reset`) between `AppleAVE2-913.64.1` and `22H390` `AppleAVE2Driver`. A single wrong field risks AVE firmware hangs or invalid bitstreams.
- **Recommended long-term architecture (matches Liter8's existing `AGXMetalA12` / `MTLCompiler` / `D331p` donor-pairing model):** Pair the **unmodified `22H390` `AppleVideoEncoder.bundle`** (`AppleVideoEncoder`, `1,543,184` B, SHA-256 `286a54da...96086`, and `Info.plist`, `2,015` B, SHA-256 `7be98725...a70f` — plus audit/pair `AppleMCTF.bundle` if needed by Camera!) with the `22H390` `AppleAVE2Driver` kext, and redirect `videocodecd`'s runtime load of `/System/Library/VideoCodecs/ave.videoencoder` to `/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/AppleVideoEncoder` in the marker-gated pure-C interposer `device/hybrid27fix/l8hybrid27.c`.

### Exact Design Steps & Pre-Implementation Verification Required in Phase 2
1. **Verify `24B156` `VideoToolbox` → `ave.videoencoder` call contract** (before writing the hook):
   - Extract/disassemble `AVEEncoderRegister` in `24B156` `ave.videoencoder` (exact signature, return type, arguments) and confirm `VideoToolbox` loads it via `dlopen("/System/Library/VideoCodecs/ave.videoencoder", ...)` + `dlsym(h, "AVEEncoderRegister")` (vs `CFBundle` or `dlsym(RTLD_DEFAULT, ...)`).
   - Confirm `VTRegisterVideoEncoderWithInfo` signature & vtable compatibility between `22H390` `AppleVideoEncoder` and `24B156` `VideoToolbox` (we already confirmed `dlopen` resolves every symbol cleanly; Phase 2 must confirm actual in-`videocodecd` hardware AVC + HEVC encoding produces playable `.mov`/`.mp4` output).
   - Confirm `22H390` `AppleVideoEncoder`'s `com.apple.videotoolbox.videoencoder.ave.{avc,hevc}` registration satisfies `24B156` `VideoToolbox` lookup (including `kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder` and `VTCopyVideoEncoderList` and `videocodecd` sandbox `file-map-executable` / AMFI trust on `/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/AppleVideoEncoder`).
   - Also check whether `AppleMCTF.bundle` is needed (Camera MCTF / temporal noise reduction) — note `24B156` did NOT have `AppleMCTF.bundle` on rootfs at the earlier listing (confirm once `24B156` DMG is mounted cleanly; `22H390` `AppleMCTF.bundle` calls `AppleAVE2Driver` `AppleAVEVA_InitSettings`).
   - Check `Info.plist` (`22H390` vs `24B156`) for `CMDependencies` / `VTIORegistryCapabilitiesKey` — if `VideoToolbox` only calls `AVEEncoderRegister` via `dlopen`, `22H390`'s unmodified `AppleVideoEncoder.bundle` replaces `/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle` cleanly.
2. **Stage unmodified `22H390` `AppleVideoEncoder.bundle` in `donor-overlay/`:**
   - Extend `scripts/hybrid_rootfs.py` (with an explicit opt-in or hybrid-bundle donor category `video_encoder_bundle`) to copy `System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/{AppleVideoEncoder,Info.plist}` (preserving hashes/sizes/modes; verify no symlink escapes). `device/sshrd_hybrid_transplant.sh` already backs up, installs, verifies SHA-256 on readback, and rolls back all `donorFiles` automatically.
3. **Marker-gated pure-C interpose in `device/hybrid27fix/l8hybrid27.c`:**
   - Interpose `dlopen` and `dlsym` (keeping zero ObjC/Foundation/CoreFoundation linkage, strictly marker-gated and reentrancy-safe):
     - When hybrid marker is active and `dlopen` is called with exact path `"/System/Library/VideoCodecs/ave.videoencoder"`, attempt `dlopen("/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/AppleVideoEncoder", mode)`; accept **only** if it exports both `H264H9EncoderRegister` and `H9EncoderRegister` (never assume by filename alone; fall back to stock `ave.videoencoder` if absent or malformed, preserving stock `24B156` behavior and non-hybrid `22H390` behavior!).
     - When `dlsym` is called on that exact redirected handle for `"AVEEncoderRegister"`, return a pure-C wrapper calling `H264H9EncoderRegister()` and `H9EncoderRegister()` (matching `AVEEncoderRegister`'s verified ABI).
     - Note: check if `videocodecd` needs `RTLD_GLOBAL`/`RTLD_LOCAL` preservation and ensure `dlsym` passes through all other handles and symbols untouched (also verify `dlclose` / handle comparison if `VideoToolbox` calls `dlsym` with `RTLD_DEFAULT` or `AVE_Plugin_*_CreateInstance`).
     - Update `device/hybrid27fix/build.sh` `__DATA,__interpose` expected size (`0x50` → `0x70`) and add host self-tests in `Tests/l8hybrid27-tests.py` covering marker-absent pass-through, wrong path, missing/corrupt bundle fallback, reentrancy, and valid redirect + `AVEEncoderRegister` synthesis.
4. **Files Expected to Touch in Phase 2 (for `@coordinator` non-overlapping assignment):**
   - `scripts/hybrid_rootfs.py` (donor-overlay staging + verification for `AppleVideoEncoder.bundle`; check overlap with other tracks touching `hybrid_rootfs.py`!)
   - `device/hybrid27fix/l8hybrid27.c`, `device/hybrid27fix/build.sh`, `device/hybrid27fix/README.md` (check overlap with `haptics-vibration` / `audio-playback-capture`!)
   - `Tests/l8hybrid27-tests.py`, `Tests/test_hybrid_rootfs.py`
   - Zero kernelcache resolver changes required (non-hybrid `boot-sep` and `boot-hybrid-sep` kernel records remain completely untouched!).

---

## 5. Cross-Dependencies & Hardware Re-Test Plan

- **With `camera-isp-video`:** **Direct shared P0 root cause.** `AppleAVE2UserClient` `sel=1/4/5` ABI mismatch breaks hardware H.264 and HEVC encoding for `cameracaptured` as well as `replayd`. Re-test Camera video recording immediately after deploying the `AppleVideoEncoder.bundle` + `l8hybrid27.dylib` fix. Also verify whether `cameracaptured` relies on `AppleMCTF.bundle` (`22H390`) or runs `AppleVideoEncoder` only via `videocodecd`.
- **With `audio-playback-capture`:** During `avw_probe`, `audiomxd` logged `AQMEIO_HAL.cpp:1603 Error -1 (-1) getting output port ID` (6×) and `Malformed MDESupportedProtocols type, must be of type dictionary in plist`. After `AppleAVE2` is restored, re-test Control Center screen recording **both with mic OFF and mic ON**, and check whether `replayd` captures app audio / mic audio or still fails in `AVAudioSession` / `newAudioTapForSystemAudioCapture` / `AQMEIO_HAL`.
- **With `proactive-system-audit` (#25) / `thumbnails-iosurface-img` / `games-app-crash`:** #25 reports `videocodecd` also crashed once on this boot (`launchctl -6`, `runs=2`) inside `CVMetalTextureCacheCreateTextureFromImage -> AGXMetalA12+0x40e46c (argsSize=0x68) -> IOGPUMetalTexture initWithDevice:...cold.4`. That is a separate `AGXMetalA12`/`IOGPU` ABI issue that can additionally kill `videocodecd` during Metal pixel-format/color conversion in screen recording or video encoding even after `AppleAVE2` is fixed.
- **With `app-env-compat-capcut` (#24):** Phase 2 scoping of `add_hybrid27` must keep `videocodecd` (and `audiomxd`, `replayd`) injected with `/usr/lib/l8hybrid27.dylib` while excluding third-party `<UUID>/*.app` bundles.
- **Discriminating live re-test after Phase 2 deploy:**
  1. Restart `videocodecd` (or reboot) and re-run `avw_probe`: expect **zero** `AVE_UC_Open` `0xe00002c2` errors in `idevicesyslog`, `HEVC_420f_HW` and `HEVC_BGRA_HW` return `ok=5 err=0`, `AVW hevc_mov_noaudio` and `AVW hevc_mov_audio` finish with `status=2` and non-zero playable files, and `videocodecd` logs `AppleVideoEncoder` (22H390 build date) instead of `AppleAVE2-913.64.1`.
  2. Start/stop Control Center screen recording (mic off, then mic on): expect no `RPRecordingErrorFailedAssetWriterInWrongState (-5825)` alert and a playable `.mp4`/`.mov` saved in Photos (with video + audio once `audio-playback-capture` is resolved).
  3. Watch specifically for: `videocodecd` sandbox denying `dlopen` of `/System/Library/Video/Plug-Ins/AppleVideoEncoder.bundle/AppleVideoEncoder`, `VTVideoEncoder` vtable mismatch/crash inside `videocodecd`, `UsingHW` reporting `1`, or `replayd` hitting a secondary `FigVirtualDisplay` / `IOSurface` / `AVAudioSession` failure after `AVE_UC_Open` succeeds.
