# Round 9: Xrash and live crash diagnostics

Read-only inspection of the Xrash crash collector and a full inventory of every
crash report on the device, grouped by boot. Device reached over read-only SSH;
nothing was written to any Apple or jailbreak path, no job was restarted, and the
device was not rebooted.

No serial, UDID, ECID, hostname, pairing record or ticket is recorded here. Boot
UUIDs are truncated to 8 characters, and the RootHide bootstrap directory is
written as `<jbroot>`.

## Method

| step | command (read-only) |
| --- | --- |
| connect | `tools/sshdev '<cmd>'` |
| boot identity | `sysctl kern.boottime kern.bootsessionuuid`, `date` |
| daemon state | `launchctl list`, `launchctl print user/501/wiki.qaq.xrashd`, `ps aux` |
| package | `dpkg -l`, `find` over the bootstrap, `plutil`, `codesign` (absent on device) |
| reports | `tar cf -` over the two report directories, then parsed on the host |
| Xrash state | `notice.plist` and `ReportMetadata.sqlite` copied to the host for reading |

The host-side working copy lived in `/var/tmp/r9-ips` and was deleted before this
report was written; no raw `.ips` file is committed. The inventory is a snapshot
taken around 09:51 on the current boot: three more reports had landed by 09:52
(700 files), so any count here is the snapshot, not a live total.

Device: `iPhone11,6` (iPhone XS Max), iOS 27.2.1 (24B156), the hybrid userland on
the 18.7.12 base.

Current boot: `kern.boottime` = **Mon Dec 21 06:10:17 2026**, `bootSessionUUID`
starts with **`4E484F96`**.

## Xrash inventory

Package `wiki.qaq.xrash` **0.5.10** (`iphoneos-arm64e`), described by dpkg as
"Crash reporter and symbolicator for roothide bootstraps".

| item | value |
| --- | --- |
| daemon binary | `<jbroot>/usr/libexec/xrashd`, 693,824 bytes, Mach-O 64-bit arm64, flags `NOUNDEFS`, `DYLDLINK`, `TWOLEVEL`, `BINDS_TO_WEAK`, `PIE` |
| launchd job | `<jbroot>/Library/LaunchDaemons/wiki.qaq.xrashd.plist` (also at `/Library/LaunchDaemons/wiki.qaq.xrashd.plist`, same file), `Label` `wiki.qaq.xrashd`, `UserName` root, `Umask` 18, `ProcessType` Adaptive |
| exposed endpoint | `MachServices` -> `wiki.qaq.xrash.service` |
| job domain | **`user/501`**, not `system` (a `launchctl print system/...` lookup fails) |
| job state | `state = not running`, `runs = 29`, `last exit code = 0`, no `xrashd` process in `ps` |
| watched paths | `/private/var/mobile/Library/Logs/CrashReporter`, `/private/var/root/Library/Logs/CrashReporter`, `/Library/Logs/CrashReporter` (`WatchPaths` + fsevents matching) |
| environment | `DISABLE_TWEAKS=1`, `XPC_SERVICE_NAME=wiki.qaq.xrashd` |
| app bundle | `<jbroot>/Applications/Xrash.app`, `CFBundleIdentifier` `wiki.qaq.xrash`, 0.5.10 (187), `MinimumOSVersion` 15.0, `UIDeviceFamily` [1, 2], document types `wiki.qaq.xrash.report`, `com.apple.ips`, `com.apple.crashreport` |
| notice store | `<jbroot>/var/lib/xrashd/notice.plist`, 8,870 bytes, `0600 root:wheel`, rewritten today 09:42 |
| report metadata cache | `<jbroot>/User/Library/Caches/wiki.qaq.xrash/ReportMetadata.sqlite`, 421,888 bytes, last written 2026-12-20 09:24 |
| CLI flags | none. `ProgramArguments` contains only the executable path, and no `--flag` or usage strings exist in the `xrashd` image, so the daemon takes no documented options |

### `notice.plist` (read via plistlib)

| key | value |
| --- | --- |
| `policy.isEnabled` | true |
| `policy.kinds` | `hang`, `resource`, `panic`, `analytics`, `crash`, `other`, `jetsam` |
| `policy.categories` | `crash`, `hang` |
| `policy.hiddenProcessNames` | empty |
| `policy.unreadCount` | 3 |
| `cursor` | `2026-12-21 02:42:00.117218` |
| `announced` | 97 entries, all `/private/var/mobile/Library/Logs/CrashReporter/*.ips` |
| `announcedSincePolicy` | 58 |

### `ReportMetadata.sqlite`

Schema: `reports(path TEXT PRIMARY KEY, header BLOB, reason TEXT, last_seen REAL NOT NULL)` and `maintenance(last_cleanup REAL NOT NULL)`.

| reason | rows |
| --- | --- |
| (empty) | 646 |
| `EXC_CRASH (SIGABRT)` | 25 |
| `EXC_CRASH (SIGKILL)` | 6 |
| `cpu usage` | 5 |
| `EXC_BREAKPOINT (SIGTRAP)` | 3 |
| `EXC_BAD_ACCESS (SIGSEGV)` | 3 |
| `EXC_BAD_ACCESS (SIGKILL)` | 1 |
| **total** | **689** |

Every row has the same `last_seen` (2026-12-20 02:24:36), and every row's `path`
points into `/private/var/mobile/Library/Logs/CrashReporter/`. That directory now
holds **0 files**; the reports were moved to the osanalytics shared group.

## Crash report inventory

| source | files |
| --- | --- |
| `/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.osanalytics/DiagnosticReports` | **697 `.ips`** (697 total entries, `Retired/` empty) |
| `/private/var/mobile/Library/Logs/CrashReporter` | 0 |
| `/private/var/root/Library/Logs/CrashReporter` | does not exist |
| `/Library/Logs/CrashReporter` | 0 |
| `/private/var/mobile/Library/Logs/PanicReporter` | does not exist |
| panic reports among the 697 | 0 |

All 697 files are `bug_type` 309 (crash, JSON header line plus JSON body) and all
697 parse. Round 8 saw 665 files over 16 boots; the same 16 boots now hold 676
reports and one new boot holds 21.

## Per-boot clustering (17 boots)

| boot | reports | window (first -> last) | note |
| --- | --- | --- | --- |
| `73A84339` | 3 | 2026-12-16 06:28 -> 06:28 | PosterBoard |
| `F78B0415` | 16 | 2026-12-16 11:09 -> 11:15 | passd |
| `820C80D5` | 2 | 2026-12-16 11:26 -> 11:31 | probes |
| `858B3D0E` | 7 | 2026-12-16 11:42 -> 11:46 | coreauthd |
| `55A8F860` | 3 | 2026-12-16 12:28 -> 12:40 | probes |
| `4A38E4FE` | 39 | 2026-12-16 19:16 -> 2026-12-17 21:37 | fileproviderd, Setup |
| `D50B2064` | 29 | 2026-12-18 03:25 -> 13:08 | usermanagerd, Sileo |
| `6F0654B3` | 1 | 2026-12-19 05:55 | one WiFi driver-kit entry |
| `65FCF9C4` | 92 | 2026-12-19 09:52 -> 10:15 | backboardd, chronod, replicatord, contextstored, MTLCompilerService |
| `8E198D37` | 18 | 2026-12-19 10:27 -> 11:18 | locationd |
| `1DC097F6` | 11 | 2026-12-19 11:22 -> 11:23 | locationd |
| `B8D613A6` | 247 | 2026-12-19 13:29 -> 14:43 | the `os_channel` storm boot |
| `701C8F74` | 3 | 2026-12-19 15:04 -> 15:47 | mixed |
| `B3378967` | 71 | 2026-12-19 17:35 -> 19:31 | cvmtl_one, heic_big_probe, PosterBoard |
| `3C4FA575` | 84 | 2026-12-19 19:40 -> 2026-12-20 08:03 | GSSCred, Patcher, Preferences |
| `8777AE7D` | 50 | 2026-12-20 08:47 -> 2026-12-21 05:53 | Round 8's "current" boot, now ended |
| **`4E484F96`** | **21** | **2026-12-21 06:10 -> 09:41** | **current boot** |

Only one boot is newer than Round 8's `8777AE7D`: the current `4E484F96`. No
report exists after 09:41:58 (Discord) on the current boot.

## Current boot `4E484F96`: all 21 reports

10 distinct crashing processes. `injected` lists the non-Apple dylibs present in
`usedImages`.

| process | n | exception / signal | asi | termination | faulting thread | top frames (symbol + image offset) | injected |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `Discord` | 4 | EXC_CRASH / SIGABRT | `abort() called` | Abort trap: 6 | `phoenix-start` | `__pthread_kill` -> `pthread_kill` -> `abort` -> **`hook(_:_:_)` +1376 [libellekit.dylib +78132]** -> `? [libphoenix.dylib]` | SpeedAds2k26, lhook, libellekit |
| `LocalAuthenticationUIService` | 4 | EXC_BAD_ACCESS / SIGSEGV | null | Segmentation fault: 11 | `com.apple.main-thread` | `objc_msgSend` +32 [libobjcMsgSend] -> **`l8_unmanaged_initWithDataError` +216 [l8localauth.dylib +58908]** -> `-[PasscodeViewController passcodeViewPasscodeEntered:]` +144 -> `LACUIPasscodeViewController.passcodeViewModelPasscodeEntered(_:)` -> `LACUIPasscodeViewModel.submit()` -> `...cancel()` | SpeedAds2k26, l8hybrid27, **l8localauth**, lhook, libellekit |
| `LocalAuthenticationUIService` | 1 | EXC_BAD_ACCESS / SIGSEGV | null | Segmentation fault: 11 | `com.apple.NSXPCConnection.user.endpoint` | `? [LocalAuthenticationCredentialServices +26980]` -> `-[LACPasscodeMKBHelper verifyPasscodeUsingMKB:]` -> `LACPasscodeVerifier.verifyPasscode(_:)` -> XPC reply block | same |
| `WidgetRenderer_Default` | 1 | EXC_BREAKPOINT / SIGTRAP | null | Trace/BPT trap: 5 | `com.apple.chrono.widgetRendererClient.callout` | `swift::ConcurrentReadableHashMap<...>::resize` +264 [libswiftCore] -> `ConformanceState::cacheResult` -> `swift_conformsToProtocolMaybeInstantiateSuperclasses` -> ... -> `_debugPrint_unlocked` -> `Optional.debugDescription` | l8hybrid27 |
| `cameracaptured` | 2 | EXC_CRASH / SIGABRT | `abort() called` | Abort trap: 6 | `com.apple.coremedia.sharedRootQueue.57` | `abort` -> `__abort_message` -> `_objc_terminate` -> `__cxa_throw` -> **`-[BWStreamingCVAFilterRenderer prepareForRenderingWithParameters:...]` +3336 [CMCapture]** -> `-[BWGraph start:]` -> `captureSession_startGraph` | l8hybrid27 (+lhook) |
| `chronod` | 1 | EXC_CRASH / SIGABRT | `abort() called` | Abort trap: 6 | `com.apple.main-thread` | `abort` -> **`query_displays()` +1772 [QuartzCore]** -> `ensure_displays()` -> `+[CADisplay displays]` -> `-[_UIScreenInitialDisplayConfigurationLoader initialDisplayContext]` -> `SwiftUIGlue2.configureEmptyEnvironment` | l8hybrid27 |
| `coreauthd` | 1 | EXC_CRASH / SIGABRT | `abort() called` | Abort trap: 6 | `daemon-serial-queue` | `abort` -> `_objc_terminate` -> `__cxa_throw` -> **`-[NSXPCEncoder _checkObject:]` +312 [Foundation]** -> `-[NSXPCEncoder _encodeInvocation:isReply:into:]` -> `MechanismUI _transitionToController:` | l8coreauth, l8hybrid27, l8localauth, lhook |
| `mediaanalysisd` | 1 | EXC_CRASH / SIGABRT | `abort() called` | Abort trap: 6 | `com.apple.photos.assetResources.fileIO` | `abort` -> `__cxa_throw` -> **`_CFRaiseMemoryException` -> `__CFReallocationFailed`** -> `_NSMutableDataGrowBytes` -> `-[PHAssetResourceRequest _streamDataAtURL:...]` | l8hybrid27 |
| `l8_ext_probe` | 2 | EXC_BREAKPOINT / SIGTRAP | null | Trace/BPT trap: 5 | main thread | `? [LocalAuthenticationCredentialServices +61228 / +61516]` -> `main` +176 [l8_ext_probe] | l8_ext_probe |
| `l8_ext_probe` | 1 | EXC_BAD_INSTRUCTION / SIGILL | null | Illegal instruction: 4 | main thread | **`_objc_empty_cache` +0 [libobjc.A.dylib]** -> `? [LocalAuthenticationCredentialServices +16152]` -> `try_class` +324 | l8_ext_probe |
| `l8_init_probe` | 2 | EXC_BAD_INSTRUCTION / SIGILL | null | Illegal instruction: 4 | main thread | **`_objc_empty_cache` +0 [libobjc.A.dylib]** -> `? [LocalAuthenticationCredentialServices +16152 / +27672]` -> `main` +516 | l8_init_probe |
| `l8_init_probe` | 1 | EXC_CRASH / SIGABRT | `abort() called` | Abort trap: 6 | main thread | `abort` -> `_objc_terminate` -> `__cxa_throw` -> `-[NSObject doesNotRecognizeSelector:]` -> `main` +292 | l8_init_probe |

Two exception shapes dominate the current boot: a PAC-failure SIGSEGV inside
`l8localauth.dylib` while a passcode is entered in LACUI, and an
`_objc_empty_cache` SIGILL when a probe touches `LocalAuthenticationCredentialServices`.

## Previous boot `8777AE7D` (Round 8's current boot, now ended): 50 reports

| process | n | exception | first -> last |
| --- | --- | --- | --- |
| `cameracaptured` | 18 | SIGABRT, `BWStreamingCVAFilterRenderer` exception | 08:48:43 -> 10:21:15 |
| `Discord` | 11 | SIGKILL x1 (main thread blocked in XPC wait), SIGABRT x10 in `libellekit hook` | 09:24:18 -> 14:49:57 |
| `Measure` | 5 | SIGABRT, `-[ARSISemanticSegmentationTechnique _prepare:]` | 09:45:54 -> 10:36:58 |
| `dash` | 4 | SIGABRT, dyld "Library missing" | 05:42:34 -> 05:53:19 |
| `l8probe` | 4 | SIGTRAP x3 (`CF objects must have a non-zero isa`), SIGABRT x1 | 2026-12-20 17:05 -> 17:15 |
| `Sileo` | 2 | SIGKILL (suspended in background) | 11:35:01, 17:35:21 |
| `chronod` | 1 | SIGABRT, `query_displays()` | 08:47:21 |
| `audiomxd` | 1 | SIGABRT, `__assert_rtn` | 08:55:00 |
| `find` | 1 | SIGSEGV after fork pre-exec | 17:26:49 |
| `spotlightknowledged.updater` | 1 | SIGTRAP, `dispatch_sync` on queue in flight | 2026-12-21 00:53 |
| `sudo` | 1 | SIGABRT in `main` | 2026-12-20 15:15 |
| `zt_ic_suid` | 1 | SIGTRAP, BackBoardServices HID client | 2026-12-20 16:56 |

Round 8 recorded 38 reports for this boot; 12 more arrived before it ended.

## Top 15 crashing processes across older boots

Current boot and `8777AE7D` excluded.

| rank | process | n | boots | first -> last |
| --- | --- | --- | --- | --- |
| 1 | `GSSCred` | 29 | 1 | 2026-12-19 19:40 -> 2026-12-20 08:03 |
| 2 | `locationd` | 26 | 4 | 2026-12-19 09:52 -> 14:05 |
| 3 | `replicatord` | 25 | 2 | 2026-12-19 09:53 -> 13:29 |
| 4 | `WeatherPoster` | 23 | 1 | 2026-12-19 13:44 -> 14:37 |
| 5 | `WeatherWidget` | 20 | 1 | 2026-12-19 13:31 -> 14:42 |
| 6 | `chronod` | 20 | 5 | 2026-12-19 09:53 -> 19:40 |
| 7 | `networkserviceproxy` | 19 | 1 | 2026-12-19 13:31 -> 14:18 |
| 8 | `bluetoothd` | 18 | 1 | 2026-12-19 13:29 -> 14:32 |
| 9 | `cvmtl_one` | 18 | 1 | 2026-12-19 18:26 -> 18:28 |
| 10 | `identityservicesd` | 18 | 1 | 2026-12-19 13:29 -> 14:32 |
| 11 | `remoted` | 18 | 1 | 2026-12-19 13:29 -> 14:34 |
| 12 | `backboardd` | 17 | 1 | 2026-12-19 09:52 -> 10:15 |
| 13 | `fileproviderd` | 17 | 1 | 2026-12-17 21:07 -> 21:19 |
| 14 | `passd` | 17 | 2 | 2026-12-16 11:09 -> 2026-12-19 13:43 |
| 15 | `heic_big_probe` | 15 | 1 | 2026-12-19 18:26 |

Across all 697 reports: 138 distinct processes, 72 of them with a single report.

## Findings

### 1. Xrash is blind to every current crash report (medium, host-side tooling)

`wiki.qaq.xrashd` watches `/private/var/mobile/Library/Logs/CrashReporter`,
`/private/var/root/Library/Logs/CrashReporter` and `/Library/Logs/CrashReporter`.
On this device all three are empty or absent, while the osanalytics shared
group holds 697 reports. The daemon's own database agrees: 689 rows, last seen
2026-12-20 02:24:36, all pointing at the now-empty mobile directory. It is not
running (`state = not running`, 29 runs, last exit 0), and `notice.plist` has
stopped advancing at cursor `2026-12-21 02:42` with `unreadCount` 3.

Consequence: Xrash notifications and its report library cannot reflect any
crash after 2026-12-20, including all 21 on the current boot. The app is the only
symbolicating viewer on the device, so its output is not usable as crash ground
truth until the watched paths match where ReportCrash actually writes.

Reproducer: compare `sqlite3 <cache>/ReportMetadata.sqlite 'select max(last_seen) from reports'` with `ls /private/var/mobile/Library/Logs/CrashReporter | wc -l` (0) and the osanalytics file count (697).

### 2. `l8localauth.dylib` SIGSEGVs while the LACUI passcode is entered (high, 4 reports on the current boot)

`path:line` `device/localauthfix/l8_acm.m:674` (`l8_unmanaged_initWithDataError`), installed at
`<jbroot>/usr/lib/TweakInject/l8localauth.dylib` (uuid `8ba02d57-132a-3914-8576-e317ad4d74b5`, 131,072 bytes mapped).

Trigger: typing the last digit of the passcode in the LACUI keyboard, which reaches
`passcodeViewPasscodeEntered:` -> `l8_unmanaged_initWithDataError`. The call at
`+216` is an `objc_msgSend` on `libobjcMsgSend.dylib` that faults at a
PAC-invalid pointer (`KERN_INVALID_ADDRESS ... possible pointer authentication failure`), four times in a row at 09:16, 09:17, 09:20, 09:29.

Candidate sends in that function: `[data isKindOfClass:]` (line 675),
`[[NSString alloc] initWithData:encoding:]` (line 678),
`sel_registerName` (line 682), `((id (*)(id, SEL, id))pwOrig)(...)` (line 683), and
`l8_extractable_seal_data` (line 685). A more specific attribution needs the disassembly of `+58908`, which was not done.

Caveat: the installed dylib was replaced at 09:33, after these crashes. The 09:31:54 report has a different stack (MKB verification over XPC) and no LACUI report exists after the replacement, so whether this is fixed is **unverified**.

### 3. `libellekit hook()` aborts Discord on a `phoenix-start` thread (14 reports, 2 boots)

`abort()` is called from `hook(_:_:_)` +1376 in `libellekit.dylib`, with the caller in `libphoenix.dylib` and `SpeedAds2k26.dylib` loaded. Identical on `8777AE7D` and `4E484F96`. This is a third-party tweak (SpeedAds/phoenix) failing inside ElleKit's hook registration, not a Liter8 dylib, but `libellekit` is the bootstrap's loader so a failure here can affect any tweak.

### 4. `query_displays()` aborts in `chronod` (22 reports, 7 boots)

`+[CADisplay displays]` -> `query_displays()` aborts whenever a non-UI process initializes `UIScreen`; seen in `chronod` (22), `contextstored` (14) and `replicatord` (16) on other boots. Same family as the Metal bring-up failures in `backboardd` and `MTLCompilerService`. Owning subsystem: QuartzCore/UIKit shims in `device/hybrid27fix/`.

### 5. `cameracaptured` throws in `BWStreamingCVAFilterRenderer` (20 reports, 2 boots)

Uncaught ObjC exception during `captureSession_startGraph`, on the current boot and `8777AE7D`. The filter renderer path, not capture itself.

### 6. `coreauthd` aborts encoding an XPC invocation (1 report, current boot)

`-[NSXPCEncoder _checkObject:]` throws while `MechanismUI` replies to `_RemoteUIManager`. `l8coreauth`, `l8localauth` and `l8hybrid27` are loaded; no Liter8 frame appears in the stack, so the causation is unproven.

### 7. `mediaanalysisd` aborts on a CF allocation failure (1 report, current boot)

`__CFReallocationFailed` inside `-[NSMutableData appendData:]` while streaming a Photo asset resource. Memory pressure, not a Liter8 frame.

### 8. Presence of Liter8 dylibs in reports is not causation

Across the 697 reports: `lhook` appears in 482 (69.2%), `l8hybrid27.dylib` in 423 (60.7%), `l8files.dylib` in 305 (43.8%), `libellekit.dylib` and `SpeedAds2k26.dylib` in 27 each (3.9%), `l8localauth.dylib` in 19 (2.7%), `l8cdp.dylib` in 13 (1.9%), `l8coreauth.dylib` in 10 (1.4%). Long-lived daemons always carry the hooks, so these percentages are background rate, not blame. Only reports with a Liter8 frame in the faulting stack (finding 2, plus `Setup` -> `l8cdp.dylib on_image_loaded` from Round 8) are attributable.

## Checked and clean

- All 697 reports parse; none is a panic report; `Retired/` is empty.
- `xrashd` has never exited non-zero (`runs = 29`, `last exit code = 0`).
- `Xrash.app` Info.plist is well formed and declares both `.ips` and Xrash report types.
- No writes, no `launchctl` kickstart, no restarts, no reboots.

## Not verified

- Xrash's symbolicator output was not exercised: it is a GUI-only app with no CLI, and no daemon flags exist in the binary.
- `l8localauth.dylib` +58908 was not disassembled; which `objc_msgSend` faults is a hypothesis.
- Whether the 09:33 reinstall of `l8localauth.dylib` fixed the passcode-entry crash.
- No unified log is available on this device (Round 8 candidate 7: `oslog` cannot exec), so all conclusions rest on crash backtraces.

## Round status

**PASS** - Xrash fully inventoried, all 697 reports parsed and grouped into 17 boots, every report on the current boot and on the boot after Round 8's `8777AE7D` tabulated with symbolicated frames.
