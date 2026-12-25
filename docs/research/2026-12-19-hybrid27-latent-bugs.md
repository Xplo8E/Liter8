# Hybrid iOS 27 (`24B156`) on `22H390`: Latent Kernel/Userland Audit & HID ABI Fix

Date: 2026-12-19  
Target: `iPhone11,6` (`d331pap`), `22H390` kernel (`kernelcache.release.iPhone11,2_4_6`) + `24B156` userland (`boot-hybrid-sep`)  
Sources: Live `2026-12-19` logs (`syslog.txt` 4,475L, `sb-startup.txt` 29,060L, `bb-startup.txt` 137,293L), live phone `/var/mobile/Library/Logs/CrashReporter/*.ips`, `h27-spawn.log`, `ioreg_IOService.txt`, `ps aux`, and static/disassembly diff of `22H390` vs `24B156` kernelcache and `24B156` DSC frameworks (`IOKit`, `libxpc.dylib`, `CoreAccessories`, `MultitouchHID`, `IOSurface`, `IOGPU`, `AudioToolbox`).

---

## 1. Executive Summary & Classification

| Issue | Severity / Status | Disposition |
| --- | --- | --- |
| `backboardd(IOKit)` `Failed to create event at index=1 , eventDataMaxSize: 139 < eventDataSize: 100663296` | **Confirmed P0/P1** | `24B156 IOKit` requires per-child 28-byte `IOHIDEventQueueHeader`, expanded `double` structs (`Type 4/11/17/37`), and `depth` (`[+0xc]`) propagation. **Fixed** in [`KernelHybridHIDEventResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelHybridHIDEventResolver.swift) + unit/fixture tests (pending `@coordinator` wiring into `KernelBootHybridSEPResolver`). |
| `SpringBoard` main thread blocked on `CommCenter` (`STTelephonyStateProvider` -> `GetRadioModuleProperty`) | **Confirmed P0/P1 (Boot Stall)** | Live `chronod-2026-12-19-060317.ips` stackshot shows `SpringBoard[485]` `main-thread` blocked in `applicationDidFinishLaunching:` waiting synchronously on XPC reply from `CommCenter[106]` (`SliceManager empty`). Needs `CommCenter` hang/reply investigation. |
| `com.apple.DriverKit-AppleBCMWLAN` crash & `bluetoothd` missing `BCM4377B2_*` firmware | **Confirmed P0/P1 (Handled)** | Diagnosed and fixed by `@wifi-bt` in [`2026-12-19-hybrid27-wifi-bluetooth.md`](2026-12-19-hybrid27-wifi-bluetooth.md) (`KernelHybridCoreCaptureResolver` + wireless overlay). |
| `chronod` `WATCHDOG` crashes (`4x` `.ips`, `bug_type 509`) | **Secondary / Consequence** | Worker queues blocked in `ReplicatorServices` (`register`); `chronod` also hits `aks_get_extended_device_state (-536870206)` fixed separately on-branch by [`KernelHybridAKSPassthroughResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelHybridAKSPassthroughResolver.swift). |
| `SpringBoard(libxpc.dylib)` `Failed to derive connection port; error 0xf` | **Benign (Fallback)** | Verified in `24B156 libxpc.dylib`: `mach_port_construct(MPO_CONNECTION_PORT=0x800)` returns `0xf` (`KERN_INVALID_CAPABILITY`) on `22H390`, logs `<Notice>`, and falls back cleanly to plain `mach_port_construct`. |
| `backboardd(CoreAccessories)` `touch authPassed = 0, fdrValidationStatus 0, authError 22` | **Benign (HW Expected)** | `iPhone11,6` has no touchscreen `AppleAuthCP` IC; `ACCHWComponentAuthService[484]` returns `EINVAL (22)` `<Info>` and completes cleanly. `MultitouchHID.plugin` proceeds normally. |
| `ApplePearlSEPDriver` `PearlSelfTestResult = 33940 (0x8494)` (`Savage`/`DCN`/`Display check failed`) | **Benign / Tethered Expected** | Expected bitmask when SEP/Pearl personalization & FDR are unpersonalized under tethered hybrid boot; Face ID disabled, non-fatal to boot/UI. |
| `runningboardd` `setGPURole failed with result = e00002c1` | **Non-fatal Unsupported** | `kIOReturnUnsupported` logged for `BackgroundAppRole`-style GPU role call; target daemons/apps keep running. |
| `QuartzCore` `GetDisplayInfo returned 0xfb294002` & `audiomxd` `Nil FBSDisplayLayout` | **Secondary to Stall** | Expected until `SpringBoard`/WindowServer finish scene & display layout bring-up. |
| `UIKit` / `Preferences` / `Safari` / `Sileo` (`24B156`) | **Unverified Runtime** | Historical `.ips` crashes in `/var/mobile/Library/Logs/CrashReporter/` are all from `18.7.12 (22H390)`. Must be re-tested after display and `SpringBoard` launch complete. |

---

## 2. Confirmed P0/P1 Kernel-to-Userland Findings

### 2.1 `IOHIDEvent` / `IOKit` Serialization ABI Mismatch (P0/P1 — Fixed in Swift Resolver)

#### Live Symptom
`backboardd(IOKit)` logged:
```text
Failed to create event at index=1 , eventDataMaxSize: 139 < eventDataSize: 100663296
```
Note `100663296 == 0x06000000`, which is an internal payload word misread as `eventDataSize`.

#### Root Cause Verified Across `22H390` Kernel & `24B156` Userland/Kernel
Disassembly of `24B156` `IOKit.framework` (`_IOHIDEventQueueDequeueCopy` at `0x18f579fa4` -> `_IOHIDEventCreateWithBytesInternal` at `0x18f57a1ec` -> `___IOHIDEventCreateWithBytesHelper` at `0x18f57a1f4`, passing `w3 = 0`) compared against `22H390` `IOHIDFamily` (`IOHIDEvent` vtable at fileoff `0xd71e78`: `+0xe0` `getLength = 0x2b28114`, `getLengthHelper = 0x2b28124`, `appendBytes = 0x2b28200`, `+0xe8` `readBytes = 0x2b28558`) and `24B156` kernel (`IOHIDEvent::readBytes = 0x2a0fab0`) identified **two cumulative wire-format incompatibilities**:

1. **Missing per-node 28-byte `IOHIDEventQueueHeader` for child events (`index >= 1`):**
   - In `24B156`, both userland `___IOHIDEventReadBytesHelper` (`0x18f586380`, `w4 = 0`) and kernel `IOHIDEvent::readBytes` (`0x2a0fab0`) emit a 28-byte `IOHIDEventQueueHeader` (`timestamp`, `senderID`, `options`, `attributeDataLength = 0`, `eventCount`) before **every** node (root and each recursive child). Correspondingly, `___IOHIDEventCreateWithBytesHelper` (`0x18f57a248`) with `w3 == 0` unconditionally loops to `0x18f57a250` on every index (`0, 1, ...`) to parse another 28-byte header before reading `[x25] = eventDataSize`.
   - In `22H390`, `IOHIDEvent::readBytes` (`0x2b28558`) writes one 28-byte root header and tail-branches to `IOHIDEvent::appendBytes` (`0x2b28200`), which flatly concatenates child `IOHIDEventData` blocks without per-child headers while `getLengthHelper` subtracts `0x1c` per child (`0x2b281c8`: `sub x20, x8, #0x1c`).
   - Consequently, **every compound kernel HID event (`eventCount >= 2`) fails at `index = 1`**: `IOKit` treats the first 28 bytes of child 0's `IOHIDEventData` as a header, reads child 0 `+0x14` as `attributeDataLength`, skips `28 + attrLen` bytes into the middle of the payload (`eventDataMaxSize = 139`), and reads shifted payload bytes (`0x06000000`) as `eventDataSize`.
   - Verified kernel producers of compound HID events on `22H390` include `AOPTouchKext` (`0x1700290`, tap-to-wake emitting `Digitizer + VendorDefined(0xff60/0xa, 8B) + Digitizer`).

2. **64-bit `double` / `Collection` struct expansion with `legacy` (`w3 = 0`) disabled, plus missing child `depth` (`+0xc`):**
   - When `w3 == 0` (`_IOHIDEventCreateWithBytesInternal`), `___IOHIDEventCreateWithBytesHelper` (`0x18f57a3ac..0x18f57a3b8`) bypasses `___IOHIDEventHasLegacyEventData` (`0x18f5b4b7c`) and enforces exact `24B156` minimum struct sizes from the jump table at `0x18f57a2f8` (`0x18f57a364: cmp w21, w8; b.lo ...`).
   - Comparing all 43 shared `IOHIDEventType` entries (`0..42`) in `22H390` (`0x6a0898`) vs `24B156` (`0x8641e8`), **exactly four shared types expanded**:
     - `Type 4` (`Translation`): `0x1c` (28 B) -> `0x28` (40 B), Q16.16 `x, y, z` -> IEEE-754 `double`.
     - `Type 11` (`Digitizer`): `0x68` (104 B) -> `0xa0` (160 B), converting `x, y, z`, `pressure, auxiliaryPressure, twist`, and `orientationType`-selected `2` or `6` orientation Q16.16 fields (`0x80000000 -> 0x7ff8000000000000` quiet NaN per `___IOHIDEventPopulateDigitizerCurrentData` `0x18f5b86d4`).
     - `Type 17` (`Pointer`): `0x20` (32 B) -> `0x30` (48 B), Q16.16 `x, y, z` -> `double`, `buttonMask` moved `+0x1c -> +0x28` + 4B zero pad.
     - `Type 37` (`Collection`): `0x10` (16 B) -> `0x18` (24 B), trailing 8 zero bytes.
   - All other shared types (`0..42`, notably `Type 1` `VendorDefined` and `Type 2/3` `Button`/`Keyboard` used by `AppleM68Buttons` / `AppleSPU`) keep identical minimum struct sizes.
   - Additionally, `24B156 IOKit` reconstructs child/sibling nesting via `out_data[0xc]` (`depth` at `0x18f57a4c4`). `22H390` `IOHIDEvent::appendChild` (`0x2b1f530`) leaves `child->_data[0xc]` as `0`, whereas `24B156` `readBytes` (`0x2a0fb14..0x2a0fb2c`) sets `depth = parent->depth + 1`.

#### Why `AppleMultitouchDeviceUserClient` / `MultitouchHID.plugin` Does Not Hit This Error Directly
`bb-startup.txt` (`L7695..L26395`) and `ioreg_IOService.txt` confirm `MultitouchHID.plugin` loads inside `backboardd`, opens `AppleMultitouchDeviceUserClient` (identical 16-selector bounds `cmp w21, #0x10` at `kc22 0x21bcc64` vs `kc24 0x1f76b30`), and completes `MTDevicePowerSetState result: 0x0`. `MultitouchHID.plugin` builds `24B156` events in userland via `IOKit` imports (`_IOHIDEventCreateDigitizerEvent`, etc.). Kernel `IOHIDEvent` serialization (`IOHIDEventServiceQueue::enqueueEvent` at `0x2b28b6c` and `IOHIDEventServiceUserClient::copyEvent` at `0x2b4e930`) hits kernel-originated HID events (`AOPTouchHIDDriver` tap-to-wake, `AppleSPU`, `AppleM68Buttons`, etc.).

#### Implemented Fix
- Created [`Sources/Liter8Core/Resolvers/Kernel/KernelHybridHIDEventResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelHybridHIDEventResolver.swift) and [`Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridHIDEventResolverTests.swift`](../../Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridHIDEventResolverTests.swift).
- Design: keeps internal kernel `IOHIDEvent._data` untouched (avoiding heap mutation or concurrency hazards); hooks `IOHIDEvent::getLengthHelper`, `readBytes`, and `appendBytes` to a 169-word cave in `com.apple.kernel` `__TEXT_EXEC` (`headSlackWords = 512`, strictly disjoint from `KernelHybridSysctlResolver` at `64`, `KernelHybridIOMFBResolver` at `256`, and tail caves) to compute `24B156` node sizes, keep per-child 28-byte headers, stamp `depth = min(255, parentDepth + 1)`, and convert `Type 4/11/17/37` into caller-supplied output buffers.
- Status: Ready for `@coordinator` wiring into `KernelBootHybridSEPResolver`.

---

### 2.2 `SpringBoard` Launch Stall on Synchronous `CommCenter` XPC (P0/P1)

In the live `chronod-2026-12-19-060317.ips` watchdog stackshot (`24B156`, captured ~8 minutes after the `05:55` reset):
- **`SpringBoard` (`PID 485`) `com.apple.main-thread` (`tid 8701`)** is blocked in `_dispatch_sync_f_slow` -> `-[STTelephonyStateProvider subscriptionInfoForSlot:]` (`0x2b584e0d0`) <- `-[SBTelephonyManager _updateState]` (`0x22736574c`) <- `-[SpringBoard _startSystemStatusServerPreApplicationController]` (`0x22737dbc8`) <- `-[SpringBoard applicationDidFinishLaunching:]` (`0x227378608`).
- **`tid 8723` (`com.apple.systemstatus.telephonystate.internalqueue`)** holds the serial queue and is blocked in `_mach_msg2_trap` inside `_xpc_connection_send_message_with_reply_sync` (`0x1805b3ae0`) <- `_SendXpcMessageWithReplyAndRetry` (`0x19ea49f48`) <- `GetRadioModuleProperty<unsigned char>` (`0x19ea591a0`) <- `-[STTelephonyStateProvider _internalQueue_updateState]` (`0x2b584d278`), awaiting a reply from **`CommCenter` (`PID 106`)**.
- `CommCenter[106]` logged `SliceManager empty` (`2x` in `sb-startup.txt`, `10x` in `bb-startup.txt`), and its threads in the `06:03:17` stackshot sat idle in `CFRunLoop` / dispatch wait without replying to `GetRadioModuleProperty`.
- **Impact:** Because `SpringBoard` never returns from `applicationDidFinishLaunching:`, Home Screen UI / scene layout never completes, producing secondary `audiomxd` errors (`Nil FBSDisplayLayout`, `No DisplayID provided!`). Note: in an earlier boot (`chronod-2026-12-19-054349.ips`, `PID 296`), `SpringBoard`'s main thread had passed this call and was in `CFRunLoop`, suggesting either a race/timeout in `CommCenter` radio initialization or an intermittent XPC reply drop that deserves direct `CommCenter` / `CoreTelephony` tracing.

---

### 2.3 Wi-Fi (`AppleBCMWLAN`) & Bluetooth (Owned by `@wifi-bt`)

`com.apple.DriverKit-AppleBCMWLAN-2026-12-19-055513.ips` (`SIGSEGV` at `0x0` in `AppleBCMWLANLogger::initWithDriverAndOptions+464`) and `bluetoothd` missing `BCM4377B2_*` firmware are documented and resolved by `@wifi-bt` in [`2026-12-19-hybrid27-wifi-bluetooth.md`](2026-12-19-hybrid27-wifi-bluetooth.md).

---

### 2.4 `chronod` Watchdog Crashes (`4x` `.ips`, `bug_type 509`)

All four `2026-12-19` `chronod` `.ips` files (`054349`, `054932`, `055929`, `060317`) terminate with `WATCHDOG` `"monitoring timed out for service"` across 5 idle widget extensions (`PhotosReliveWidget`, `CalendarWidgetExtension`, `weather.widget`, `news.widget`, `Maps.GeneralMapsWidget`, `MusicWidgets`).
- In `060317.ips` (`PID 486` `chronod`), four queues (`ReplicationService`, `tasksession.execution.3/4`, `com.apple.chronod.placeholders`, `com.apple.chronod.replication.activities`) are blocked in `_kevent_id` / `__dispatch_sync_f_slow` inside `ReplicatorServices` (`_$s18ReplicatorServices0A6ClientC8registeryyKF`).
- Separately, `chronod` and `BiomeFoundation` logged `aks_get_extended_device_state failed with error: -536870206` (`0xe00002c2`, selector 35), which is already addressed on-branch by Track C's [`KernelHybridAKSPassthroughResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelHybridAKSPassthroughResolver.swift) (not present in the Dec 19 captured kernel).

---

## 3. Verified Benign / Hardware-Expected Findings

1. **`SpringBoard(libxpc.dylib)` `Failed to derive connection port; error 0xf` (`94x` in `sb-startup.txt`, also `chronod`/`backboardd`/`audiomxd`/`CommCenter`/`locationd`/`cameracaptured`):**
   - Verified in `24B156 libxpc.dylib` (`0x1805b6828..0x1805b6cc0` and `0x1805b70ac..0x1805b7204`): `mach_port_construct` with `MPO_CONNECTION_PORT` (`0x800`) returns `KERN_INVALID_CAPABILITY` (`0xf`) on `22H390` XNU, logs `<Notice>`, falls back cleanly to plain `mach_port_construct`, and skips check-in verification via `w8` guard (`0x1805b70ac`). **No kernel or userland patch needed.**
2. **`backboardd(CoreAccessories)` `touch authPassed = 0, fdrValidationStatus 0, authError 22`:**
   - Verified in `24B156 CoreAccessories` (`0x205a5ec10..0x205a5ee14`), `bb-startup.txt` (`L8041..L8089`), and `ioreg_IOService.txt`: `ACCHWComponentAuthService[484]` enumerates `AppleAuthCP` services (only `0x40000` Relay and `0x10004` Dock on `iPhone11,6`; XS Max has no touchscreen auth IC), sets `authPassed = 0, authError = 22` (`EINVAL`), logs `<Info>`, and invokes the completion handler cleanly.
   - `BackBoardHIDTouchEventProcessor` (`BKTouchAuthenticationSlotRecord`) handles display/SecureUI touch region verification (`Face ID` / `Apple Pay` slots), unrelated to `ACCHWComponentAuth`.
3. **`backboardd(MultitouchHID)` `getMultitouchReport returned error 0xe00002bc`:**
   - `Can't fetch Orb spec from FW, falling back to default` — explicit built-in fallback.
4. **`ApplePearlSEPDriver` (`PearlSelfTestResult = 33940 = 0x8494`: `Savage` / `DCN` / `Display check failed`):**
   - `ioreg_IOService.txt` records `PearlSelfTestResult = 33940` (`0x8494`). Per `kc22` `0x22aa320..0x22aa610`, this bitmask decodes to `0x8000` (`Savage certificate loading failed`), `0x0400` (`Display check failed`), `0x0080` (`DCN Kernels loading failed`), `0x0010` (`Romeo Serial number check failed`), `0x0004` (`FDR Data check failed`).
   - `syslog.txt`, `sb-startup.txt`, and `bb-startup.txt` contain zero `ApplePearlSEPDriver` failures; Pearl only processed idle `Cancel (6)` commands cleanly. Expected on tethered/hybrid boot without personalized Pearl SEP/FDR assets (Face ID unavailable; non-fatal).
5. **Non-fatal warning noise observed in Dec 19 boot logs:**
   - `runningboardd` `setGPURole failed with result = e00002c1` (`41x` `bb-startup`, `8x` `sb-startup`): `kIOReturnUnsupported`; `24B156 IOGPU` includes `BackgroundAppRole` strings not implemented in `22H390` kernel. Target processes remain alive.
   - `QuartzCore` `GetDisplayInfo returned 0xfb294002` (`180x` `bb-startup`) and `audiomxd` `Nil FBSDisplayLayout` / `No DisplayID provided!`: secondary to display/WindowServer not yet reaching active layout while `SpringBoard` stalls.
   - `backboardd(IOKit)` `IOHIDSessionFilterCreateWithClass Failed to initialize filter` (`6x` `bb-startup`): `HIDRMSessionFilter.plugin` fails initialization; `11` sibling session filters including `MultitouchSessionFilter` load cleanly.
   - `SpringBoard(BaseBoard)` `Unable to obtain a task name port right for pid ...: (os/kern) failure (0x5)` (`9x` `sb-startup`): expected unentitled `task_name_for_pid` (`KERN_FAILURE`).
   - `kernel(Sandbox)` `Profile backboardd extends autobox but no autobox profile available for its executable` (`8x` `bb-startup`): non-fatal `sandbox` profile warning.

---

## 4. Cross-OS (`22H390` Kernel vs `24B156` Userland) Subsystem Audit

| Subsystem | Observed Hardware / Registry | Static `22H390` vs `24B156` ABI Check | Verification Status |
| --- | --- | --- | --- |
| **Metal / GPU (`AGXAcceleratorG11P_B0`, `IOGPU`)** | Registered & matched; `AGXDeviceUserClient` open | `externalMethod` selector limit (`cmp w1, #0x10`) and full 41-method descriptor string (`"AGXDeviceUserClient\0121111121222121211111111111122112112122"`) are **identical** between `kc22` (`0xe334b` / `0x16b0574`) and `kc24` (`0x112074` / `0x11b9a0c`). | Static ABI verified; **live UI rendering unverified** until `SpringBoard` presents. |
| **`IOSurface` (`IOSurfaceRootUserClient`)** | Active | 41-method descriptor string matches across `kc22` (`0x6dabf0`) and `kc24` (`0x8ad14c`) except selector 31 (`'1'` -> `'8'`). Core allocation/lock/swap methods `0..30` match. | Static ABI verified for selectors `0..30`; selector 31 & runtime compositor swaps **unverified**. |
| **Display (`IOMobileFramebuffer`)** | `3` `IOMobileFramebufferUserClient` instances open | `SwapEnd` struct `0x6e0 -> 0x514` bridged by Track C's [`KernelHybridIOMFBResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOMFBResolver.swift). | Bridged on-branch; live display frames pending post-fix hardware boot. |
| **Audio (`AppleEmbeddedAudio`, `audiomxd`, `IOAudio2DeviceUserClient`)** | `AppleEmbeddedAudio` + `audiomxd[140]` running | `"IOAudio2DeviceUserClient\01211111212221212111111111111121121"` is **identical** between `kc22` (`0x67bb16`) and `kc24` (`0x83a806`). `audiomxd` `No DisplayID provided!` is secondary to `SpringBoard` launch stall. | Static UC ABI verified; live audio playback/capture **unverified**. |
| **HID / Touch / Buttons** | `AOPTouchHIDDriver`, `AppleMultitouchDevice`, `AppleM68Buttons` registered | `AppleMultitouchDeviceUserClient` `externalMethod` bounds identical (`cmp w21, #0x10`). `IOHIDEvent` queue/client serialization incompatible without [`KernelHybridHIDEventResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelHybridHIDEventResolver.swift). | `KernelHybridHIDEventResolver` verified on synthetic + `22H390` kernelcache; live touch **unverified** on hardware until flashed & booted. |
| **LaunchServices / UI Apps (`Preferences`, `Safari`, `Sileo`)** | `lsd[301]` & `SystemDataOnly-com.apple.LaunchServices-35651614-v2.csstore` active; `h27-spawn.log` lists 282 spawns | Historical `Sileo`, `Preferences`, `Files`, `Camera`, `BrowserEngineKit.Intermediary` `.ips` files in `/var/mobile/Library/Logs/CrashReporter/` all carry `os_version: iPhone OS 18.7.12 (22H390)` (none from `24B156`). | **Unverified** on `24B156` until `SpringBoard` completes launch and apps run interactively. |
| **Camera (`AppleH10CamIn`) / Baseband (`AppleBasebandD101`) / USB (`AppleUSBDeviceMux`)** | Registered & matched in `ioreg_IOService.txt` | USB/SSH (`dropbear`) operational; baseband (`CommCenter` / `SliceManager empty` / `SpringBoard` `GetRadioModuleProperty` stall) blocks `SpringBoard` main thread. | Camera capture **unverified**; `CommCenter` -> `SpringBoard` stall **confirmed**. |

---

## 5. Next Actionable Checks

1. Wire `KernelHybridHIDEventResolver` into `KernelBootHybridSEPResolver` (`@coordinator`).
2. Investigate why `CommCenter[106]` fails to reply to `GetRadioModuleProperty` (`STTelephonyStateProvider`) during `SpringBoard` `applicationDidFinishLaunching:` (compare `CommCenter` XPC / `SliceManager empty` logs and `CoreTelephony` entitlements/services on `24B156`).
3. Once `SpringBoard` reaches Home Screen with `KernelHybridIOMFBResolver` + `KernelHybridHIDEventResolver` + `KernelHybridCoreCaptureResolver` active, verify interactive touch (`AOPTouch` wake + `MultitouchHID` gestures), `AppleM68Buttons`, audio (`audiomxd`), GPU/Metal rendering, `Preferences`, `MobileSafari`, and `Sileo`.
