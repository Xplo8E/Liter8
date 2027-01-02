# Hybrid27 Round 6: `chronod`/`query_displays()` `SIGABRT` & `com.apple.gpsd` Exit-255 Investigation

Date: 2026-12-19  
Target: `iPhone11,6` (`d331pap`, A12) booting `24B156` (iOS 27.2.1) userland on `22H390` (iOS 18.7.12) kernel/SEP (Round 5 `1339`-record `boot-hybrid-sep` + `normal-hybrid-sep`; current boot `17:35:12` local)  
Worker: `games-app-crash` (Phase 2 read-only pivot; SSH port `2247`; **zero shared source edits**)

## Executive Summary

| Issue | Verdict | Action Needed |
| --- | --- | --- |
| **1. `chronod` / `replicatord` / `contextstored` / `healthappd` / `callservicesd` — `QuartzCore: query_displays()+1772` `SIGABRT`** | **No daemon-specific bug.** Of `68` matching `.ips` files, `53` are `query_displays()` `SIGABRT` (`6` are `chronod` `bug_type=509` placeholder watchdogs from `05:43..06:57`; `9` are `replicatord` Round 4 `os_channel_init_ring+264` `SIGTRAP` from `13:29`). **`50 / 53`** cluster 1-for-1 with Round 4's `17` `backboardd` `warmup_shaders` crashes (`09:53..10:15`). The remaining **`3 / 53`** are `1x chronod` per cold boot (`10:27`, `11:22`, `17:35`), hitting `query_displays()`'s `5.0 s` retry timeout while `backboardd` still has `out_of_process_display_observation` restricted (`0xfb294002`). On the current boot, `backboardd[72]` (`runs=1`) and restarted `chronod[268]` (`runs=2`) have stayed up **>1 h 12 m** with zero subsequent crashes. | **No code patch required.** Monitor cold-boot `chronod` timing only if `backboardd` startup regresses beyond `5 s` (no `QuartzCore` timeout relaxation recommended without evidence of ongoing impact). |
| **2. `com.apple.gpsd` (`runs=16 -> 19`, `last exit code = 255`)** | **Not crashing (`0` `.ips` reports). Exit code `255` is built into `gpsd`'s normal exit helper.** `GpsdRuntime::forceExit(const char*)` (`0x100179884`) unconditionally calls `_exit(-1)` (`255`). Both `clientsCount == 0` (`GpsdDaemonManager::clientsCountUpdateImpl(0)` -> `handleHelperRequest(EXIT)`) and clean `SIGTERM` (`handleSignal(15)` -> `handleHelperRequest(EXIT)`) funnel through `delayExit("", 100)` -> `forceExit("delayExit")` -> `_exit(-1)`. `gpsd` stayed alive `10 m 00 s` (`13494`) and `4 m 13 s+` (`14791`) cleanly on device. | **No code patch justified from current evidence.** Capture a live idle-to-exit `oslog` window (without sending `SIGTERM`) only if confirming none of the `15` prior exits hit an error caller (`OpenComm`, `FatalCommError`, `QueueHang`, `ResponseFailure`, etc.) is needed; outdoor GNSS fix remains unverified. |

---

## 1. `QuartzCore: query_displays()+1772` `SIGABRT`

### 1.1 Exact Crash Corpus Breakdown (`68` Files on Device)

Fetched all matching files from `/private/var/mobile/Library/Logs/CrashReporter/` via SFTP and classified every `.ips` file:

| Process | `query_displays()` `SIGABRT` | `bug_type=509` Stackshot | `os_channel_init_ring+264` `SIGTRAP` | Total |
| --- | ---: | ---: | ---: | ---: |
| `chronod` | `19` | `6` (`05:43..06:57`) | `0` | `25` |
| `replicatord` | `16` | `0` | `9` (`13:29:28..13:29:54`) | `25` |
| `contextstored` | `14` | `0` | `0` | `14` |
| `healthappd` | `3` | `0` | `0` | `3` |
| `callservicesd` | `1` | `0` | `0` | `1` |
| **Total** | **`53`** | **`6`** | **`9`** | **`68`** |

All verified `query_displays()` crashes share the exact same abort chain:

```text
__pthread_kill+8 <- pthread_kill+268 <- abort+148
  <- QuartzCore+0x102ea0 query_displays()+1772
  <- QuartzCore+0x23b8 ensure_displays()+160
  <- QuartzCore +[CADisplay displays]+36   (or +[CADisplay mainDisplay]+32)
```

*(Checked individually: `chronod-2026-12-19-173549.ips`, `chronod-2026-12-19-112247.ips`, `replicatord-2026-12-19-101550.ips`, `contextstored-2026-12-19-101550.000.ips`, `healthappd-2026-12-19-101550.0004.ips`, `callservicesd-2026-12-19-095325.0003.ips`.)*

The `9` `replicatord-2026-12-19-1329*.ips` crashes are **not** `query_displays()`: inspecting `replicatord-2026-12-19-132928.ips` and `replicatord-2026-12-19-132954.ips` confirms `EXC_BREAKPOINT / SIGTRAP` at `libsystem_kernel.dylib:os_channel_init_ring+264` (the Round 4 Skywalk metadata mismatch, already fixed in Round 5). The `6` `chronod` `05:43..06:57` entries are `bug_type=509` `WATCHDOG` placeholder timeouts (`monitoring timed out for service`).

### 1.2 1-for-1 Correlation with `backboardd` Outage & Cold Boots

Grouping all `53` `query_displays()` crashes by `captureTime` `HH:MM` alongside the `17` historical `backboardd` crashes (`warmup_shaders` `SIGSEGV`, documented in `docs/research/2026-12-19-hybrid27-round4-springboard-ui.md`):

| `HH:MM` | `backboardd` | `chronod` | `replicatord` | `contextstored` | `healthappd` | `callservicesd` | Context |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `09:52` | `1` | `0` | `0` | `0` | `0` | `0` | `backboardd` crash loop starts |
| `09:53` | `5` | `5` | `5` | `5` | `0` | `1` | Round 4 `backboardd` crash storm |
| `09:54` | `5` | `5` | `5` | `3` | `0` | `0` | Round 4 `backboardd` crash storm |
| `09:55` | `2` | `2` | `2` | `2` | `0` | `0` | Round 4 `backboardd` crash storm |
| `09:57` | `1` | `1` | `1` | `1` | `0` | `0` | Round 4 `backboardd` crash storm |
| `09:59` | `1` | `1` | `1` | `1` | `1` | `0` | Round 4 `backboardd` crash storm |
| `10:05` | `1` | `1` | `1` | `1` | `1` | `0` | Round 4 `backboardd` crash storm |
| `10:15` | `1` | `1` | `1` | `1` | `1` | `0` | Last `backboardd` crash (`10:15:50.0002`) |
| `10:27` | `0` | `1` | `0` | `0` | `0` | `0` | Cold boot (`elapsed=6.32 s`) |
| `11:22` | `0` | `1` | `0` | `0` | `0` | `0` | Cold boot (`elapsed=8.12 s`) |
| `17:35` | `0` | `1` | `0` | `0` | `0` | `0` | Current cold boot (`elapsed=7.62 s`) |

Exact timestamps of the `3` non-storm `chronod` cold-boot aborts:
- `chronod-2026-12-19-102722.000.ips`: `procLaunch = 10:27:15.4070`, `captureTime = 10:27:21.7278`, `elapsed = 6.32 s` (`pid 132`, `.ips` bucketed `uptime=85s`).
- `chronod-2026-12-19-112247.ips`: `procLaunch = 11:22:37.7047`, `captureTime = 11:22:45.8215`, `elapsed = 8.12 s` (`pid 127`, `.ips` bucketed `uptime=92s`).
- `chronod-2026-12-19-173549.ips`: `procLaunch = 17:35:22.3360`, `captureTime = 17:35:29.9604`, `elapsed = 7.62 s` (`pid 135`, `.ips` bucketed `uptime=240s`).

### 1.3 Static Disassembly (`24B156` `QuartzCore`, `__TEXT 0x1842d4000`)

1. **`query_displays()` (`0x1843d67b4`):**
   - Computes deadline `now + CAHostTimeWithTime(5.0)` (`0x1843d67f0..0x1843d6800`: `fmov d0, #5.0`).
   - Loops calling `_CARenderServerGetServerPort(0)` (`0x1843d6820`) and `__CASGetDisplays(port, &buf, &len)` (`0x1843d6834`).
   - Retries with `usleep(0x7a120)` (`500,000 us` = `0.5 s`, `0x1843d6868..0x1843d6870`) **only** when return code `w19` is **`0xfb294002`** (`-81182718`, loaded into `w25` at `0x1843d6814..0x1843d6818`) or **`-308`** (`MIG_SERVER_DIED`, `cmn w19, #0x134` at `0x1843d6854`).
   - After the `5.0 s` deadline (or on any other non-zero `kr`), jumps to `0x1843d6e40`, logs `__TEXT,__oslogstring` `0x184735824` (`"CoreAnimation: Unable to query displays from server (%d)"`), and calls `abort()` (`0x1843d6e9c`). (`x19 = 0x6` in `.ips` registers is overwritten inside `__pthread_kill`.)
   - Note: `port == 0` branches to `0x1843d6d14`, not `0x1843d6e40`. Thus `elapsed = 6.32–8.12 s` on the 3 cold-boot crashes indicates the `5.0 s` retry loop timed out on `-308` or `0xfb294002` (not an immediate unknown error or missing server port).

2. **Origin of `0xfb294002` (`0x1eb040176` OOP display observation gate):**
   - `shared_server_init` (`0x184651d38..0x184651d6c`) checks CFPreferences key `"disableOutOfProcessDisplayObservation"` (`0x1e22719a0` -> `0x1847219f1`) or env var `"CA_DISABLE_OOP_DISPLAY_OBSERVATION"` (`0x1847220ec`); if enabled, executes `stlrb w9=1, [0x1eb040176]`.
   - `24B156` `/usr/libexec/backboardd` imports external symbol `_kCAWindowServerDisableOutOfProcessDisplayObservation` from `QuartzCore` (confirmed via `xcrun nm -m`).
   - `__XGetDisplays` (`0x1842fe8e4..0x1842fe904`, `0x1842fea60..0x1842fea6c`), `__XGetDisplayInfo` (`0x1843d939c..0x1843d93bc`), and `__XGetDisplayInfoShmem` (`0x1846d8558..0x1846d8574`) all read `ldarb w8, [0x1eb040176]`. When `w8 == 1`, they compare caller `audit_token.val[5]` (PID) against `0x1881383c0`, which resolves via `dyld_shared_cache_arm64e.02` -> `0x23cbca15c` (`dyld_shared_cache_arm64e.42`: cached PID read, fallback `mov x16, #20; svc #0x80` = `getpid()`). Any out-of-process caller receives **`0xfb294002`**.
   - `-[CAWindowServer enableOutOfProcessDisplayObservation]` (`0x18465259c..0x1846525b0`) and `__XEnableOutOfProcessDisplayObservation` (`0x1846d8454..0x1846d846c`) clear `0x1eb040176` to `0` and post `"com.apple.CoreAnimation.CAWindowServer.DisplayChanged"` (`0x184721ccd`).
   - `24B156` `backboardd` references `enableOutOfProcessDisplayObservation` (present in binary; `disableOutOfProcessDisplayObservation` and `CA_DISABLE_OOP_DISPLAY_OBSERVATION` strings absent; `com.apple.backboardd.plist` has no `EnvironmentVariables`).

### 1.4 Current Boot Live State (`18:45:49` Check)

- `backboardd` (`pid 72`, started `17:35:21`): `runs = 1`, `last exit code = (never exited)`, uptime `01:10:28`.
- `chronod` (`pid 268`, started `17:35:28`): `runs = 2` (restarted once after `17:35:22 -> 17:35:29` abort; `com.apple.chronod.plist` has `KeepAlive = { Crashed = true }`, `ThrottleInterval = 3`), uptime `01:10:21`.
- `contextstored` (`pid 69`, `17:35:21`), `callservicesd` (`pid 169`, `17:35:23`), `replicatord` (`pid 202`, `17:35:24`), `healthappd` (`pid 7950`, `18:04:56`): all running cleanly with zero crashes on the current boot.

### 1.5 Assessment & Unverified Items

- **Proven:** The `50/53` `09:53..10:15` storm was strictly downstream of Round 4's `backboardd` `warmup_shaders` crash loop. The `3/53` cold-boot `chronod` aborts occur once per boot when `chronod` calls `+[CADisplay displays]` within `~1 s` of `backboardd` launch and `backboardd` does not finish enabling out-of-process display observation within `5.0 s`.
- **Unverified:** We did not capture live early-boot `oslog` for `17:35:21..17:35:29` to distinguish whether `chronod[135]` specifically received `0xfb294002` (OOP observation disabled while `backboardd` initialized) vs `-308` (`MIG_SERVER_DIED`) during those `7.62 s`. Neither case requires modifying `QuartzCore` or `chronod`. Note that the `17:35:29` `chronod` restart self-recovers cleanly with `ThrottleInterval = 3`.

---

## 2. `com.apple.gpsd` (`runs=16 -> 19`, `last exit code = 255`)

### 2.1 Live State & Configuration

- `user/501/com.apple.gpsd` (`/System/Library/LaunchDaemons/com.apple.gpsd.plist`):
  - `ProgramArguments = ["/usr/libexec/gpsd"]`, `UserName = "_gpsd"`, `GroupName = "_gpsd"`, `POSIXSpawnType = "Interactive"`, `MachServices = { "com.apple.gpsd" = true }`.
  - `KeepAlive = { AfterInitialDemand = true, SuccessfulExit = false }`.
  - `launchctl` properties: `supports transactions | supports pressured exit | inferred program | platform binary | exponential throttling | needs proxy | tle system`.
- Crash reports: **`0`** `gpsd*.ips` files in `/private/var/mobile/Library/Logs/CrashReporter/` (and `/private/var/mobile/Library/Logs/CrashReporter/gpsd` does not exist).
- Hardware/driver presence: `locationd[79]` (`runs=1`, never exited, started `17:35:21`). `ioreg` shows `gps` (`AppleSimpleUARTSync`, `compatible="gps,bcm4773"`) with `AppleEmbeddedGPSControl` -> `AppleEmbeddedGPSControlUserClient` and `/dev/{cu,tty,uart}.gps` (`/dev/cu.gps` mtime `Dec 19 18:32`). Round 5 (`docs/research/2026-12-19-hybrid27-round5-location-weather.md`) already confirmed `AppleEmbeddedGPS` `IOExternalMethodDispatch` `[0..8]` is ABI-identical between `22H390` and `24B156`.
- Persistent state (`/private/var/db/gpsd/`, `drwx------ _gpsd:_gpsd`):
  - `gps_nvstore.bin` (`27,667` B, `Dec 19 18:32`)
  - `gps_nvstore.bin.bak` (`27,667` B, `Dec 19 18:32`)
  - `longTermPredictions.bin` (`236,636` B, `Dec 19 17:35`)
  - `rtistore.bin` (`160` B, `Dec 19 18:02`)
- Live startup (`gpsd[14791]`, `18:43:43.931 -> 18:43:44.083`, `idevicesyslog`):
  - `temporary-sandbox` applied; `l8files.dylib` hooks installed (`mask=0x3fffff`, `marker=0`); `lhook` loaded ElleKit (`pid=14791 executable=gpsd`).
  - `gpsd_plistpath: Library/Managed Preferences/mobile/gpsd.plist defaults (null)` (benign default override absent).
  - `activating connection: mach=true listener=true peer=false name=com.apple.gpsd` -> `serviceName com.apple.gpsd started`. Zero `<Error>` or `<Fault>` lines during startup.
- Observed lifetimes (before and after diagnostic `SIGTERM`s that bumped `runs` `16 -> 19`):
  - `pid 13494`: started `18:32:26`, stayed up **`10 m 00 s`** until diagnostic `SIGTERM` at `18:42:26`.
  - `pid 14723`: started `18:42:27`, logged `GpsdSessionMonitor,autoRelease,confirming,2/3` at `18:42:48.053`, received diagnostic `SIGTERM` at `18:42:49.094`.
  - `pid 14753`: started `18:42:49`, stayed up until diagnostic `SIGTERM` at `18:43:42`.
  - `pid 14791`: started `18:43:43`, still `state = running` at `18:47:56` (**`4 m 13 s`**, `runs = 19`, `last exit code = 255`).

### 2.2 Disassembly Proof: Why Normal Exits Report `255` (`24B156` `/usr/libexec/gpsd`)

1. **Unconditional `_exit(-1)` in `GpsdRuntime::forceExit(const char*)` (`0x100179884`):**
   - Logs `#runtime,forceExit,reason,%{public}s` (`0x19fbbb`).
   - Executes `mov w0, #-1; bl 0x10017a254` (`_exit(-1)` -> exit status **`255`**).
   - `GpsdRuntime::delayExit(const std::string&, int)` (`0x100140910`) logs `#runtime,delayExit,reason,%{public}s,delay,%{public}d` (`0x19fb6a`), schedules block `0x100179820` after `delay` ms, and calls `forceExit("delayExit")` (`0x100179880`) -> **`255`**.

2. **Clean `SIGTERM` / `SIGINT` path (`GpsdDaemonManager::handleSignal`, `0x1001543bc`) — live-confirmed:**
   - Handles `SIGINT (2)` and `SIGTERM (15)` -> `handleTerminationSignal` -> `GpsdProtobufRouter::handleHelperRequest(0x24)` (`0x1001702f0`).
   - `ProtobufUtil::stringify(0x24)` (`0x10000be44..0x10000be58`) produces `0x54495845` = **`"EXIT"`**.
   - Live `idevicesyslog` on `gpsd[14723]` (`18:42:49.094..18:42:49.310`) confirmed the full chain:
     ```text
     #GpsdDaemonManager,handleSignal,15
     #GpsdDaemonManager,received SIGTERM
     #GpsdDaemonManager,handleTerminationSignal,receipt
     #GpsdDaemonManager,handleTerminationSignal,processing
     #router,handleHelperRequest,type,EXIT,allowed,1
     #gdm,receivedRequest,EXIT
     <Error>: #gdm,EXIT request via XPC
     #gdm,Preparing for termination,reason,,stopDevice,1
     #gdm,Completed exit preparations
     #runtime,delayExit,reason,,delay,100
     #runtime,delayExit,exitNow
     #runtime,forceExit,reason,delayExit
     ```
   - `launchd` immediately recorded `last exit code = 255` (and because `KeepAlive.SuccessfulExit = false`, restarted `gpsd`).

3. **Zero-clients path (`GpsdDaemonManager::clientsCountUpdateImpl`, `0x1001542f8`):**
   - When `clientsCount > 0`: logs `GpsdDaemonManager,clientStateUpdate,connected` (`0x1a2507`) and calls `handleHelperRequest(0x20)` (`"PING"`, `0x474e4950` at `0x10000bc80..0x10000bc90`).
   - When `clientsCount == 0`: logs `GpsdDaemonManager,clientStateUpdate,noClient` (`0x1a2535`) and calls `handleHelperRequest(0x24)` (`"EXIT"`) -> `delayExit("", 100)` -> `forceExit("delayExit")` -> **`255`**.

4. **Idle session monitor (`GpsdSessionMonitor::autoRelease`, `0x10003315c`):**
   - Increments confirmation counter across 3 ticks (`10,000 ms` `GnssTimer`, `0x2710` at `0x100033248`), logging `autoRelease,confirming,%{public}d/%{public}d` (`0x19f964`) and `autoRelease,confirmed` (`0x19f9a4`).
   - Calls `GpsdSessionMonitor::stop()` (`0x100036984`), which notifies listeners, resets `OsTransaction` to `nullptr` (`0x100036a9c..0x100036aa0`), and calls `GnssRuntime::stopDeviceLoop()` (`0x100036ac0`). It does **not** directly call `forceExit`/`delayExit`, but dropping `OsTransaction` allows `launchd` pressured exit to send `SIGTERM` -> `_exit(-1)` (`255`).

5. **All non-normal `forceExit` / `delayExit` / `bounceExit` callers catalogued (`24B156` `gpsd`):**
   - `0x10000a988` (`GnssQueueWatchdog::tick`): `forceExit("QueueHang")`
   - `0x10000e394` (`checkResponseFailure`): `delayExit("ResponseFailure", 100)`
   - `0x100043914` (`GpsdIndicationHandler::handleException`, table `0x1001cf9f8`): `Start`, `Stop`, `OpenComm`, `VendorPanicHwStuck`, `FatalCommError`, `PvtmWatchdog`
   - `0x10004634c`: `forceExit("ExitCompletedWatchdog")`
   - `0x100066d08`: `bounceExit("deviceVisionMismatch")`
   - `0x100161450`: `delayExit("deviceRestarting,buildDeviceNak", 100)`
   - `0x10016ec0c` (`GpsdGnssDeviceRequestQueue::setupWatchdog`): `delayExit("#router,watchdog,pendingResponse", 100)`
   - `0x100173fe4`: `delayExit("hard clear", 100)`
   - `0x10017435c`: `delayExit("Request::Exit", 100)`
   - `0x100006494`, `0x10000673c` (`GpsdGnssDeviceManager::handleRequest`): `delayExit(..., 100)`
   - `0x100054870` (`GnssHal::InterfacesImpl::createInterfaceDarwin`): `forceExit(dynamic_string)`

### 2.3 Assessment, Side Observations & Unverified Items

- **Proven:** `gpsd` has `0` crash reports, starts cleanly, keeps `/private/var/db/gpsd/` state current, ran `10 m 00 s` (`13494`) and `4 m 13 s+` (`14791`) without self-exiting, and **always** produces exit code `255` even on a completely clean `SIGTERM` or `noClient` `EXIT`.
- **Cross-track observation (not a `gpsd` crash):** `gps_startup.txt` confirmed `lhook` injected ElleKit and `l8files.dylib` (`mask=0x3fffff, marker=0`) into `gpsd` under the pre-Phase-2 device config. `@app-env-compat-capcut`'s Phase 2 scoping (`whitelistMode = true` / narrowed `l8files.plist`) already addresses broad daemon injection.
- **Unverified (cannot be ruled out without targeted capture):**
  - We did **not** capture the exact `#runtime,forceExit,reason,...` log line for the `15` prior restarts (`runs=16` over `~57 min` prior to our test, or `runs=5` noted in Round 5). Thus, while `noClient` `EXIT` / `launchd` pressured-exit `SIGTERM` explains `exit=255` cleanly, we did not prove none of those `15` exits came from one of the error callers in §2.2 (e.g., `OpenComm`, `ResponseFailure`, `QueueHang`, `FatalCommError`).
  - **Smallest discriminating test:** leave `gpsd` undisturbed under `idevicesyslog` / `oslog -p gpsd` across a full idle-to-exit cycle (and a `Maps`/`CoreLocation` session) to verify the `#runtime,forceExit,reason,...` (or `#gdm,receivedRequest,EXIT`) string, and test an outdoor GNSS fix separately.
  - `22H390` `com.apple.gpsd.plist` and `22H390` `/usr/libexec/gpsd` were not diffed against `24B156`.

---

## 3. Proposed Architectural Changes & Files

**None.** Neither investigation produced evidence of a defect requiring a kernel, `QuartzCore`, `gpsd`, or workflow patch:
- The `chronod`/`query_displays()` `50/53` burst is already resolved by Round 4/5 `backboardd` stability (`backboardd[72]` `runs=1`). The `3/53` cold-boot `chronod` aborts self-recover in `3 s`.
- `com.apple.gpsd` `last exit code = 255` is an inherent artifact of `GpsdRuntime::forceExit` calling `_exit(-1)` on normal `EXIT`/`SIGTERM` teardown, with zero crash reports.
- Shared source files were not modified.
