# Hybrid iOS 27.2.1 (`24B156`) Performance Audit — `iPhone11,6` (A12 `T8020`)

**Date:** 2026-12-19  
**Target:** iPhone XS Max (`iPhone11,6`, `D331pAP`, A12 `T8020`, 6 cores, 3.67 GiB usable RAM)  
**Software stack:** iOS 18.7.12 kernel (`22H390`, `xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`) + iOS 27.2.1 (`24B156`) userland, RootHide mode  
**Current boot window:** booted `2026-12-19 19:39:52 +0700`; sampled at uptime `2h58m–3h02m` (`~10,680–10,911 s`)  
**Repo commit audited:** `96fc7e0` (`HEAD`)  
**Mode:** Read-only live SSH inspection + static codebase audit (no code or device state modified)

> **Evidence & redaction note:** Sensitive identifiers (ECID, UDID, serial numbers, device hostname, credentials, and exact `.jbroot-<16HEX>` suffix) are omitted or masked as `.jbroot-<HEX>`. Measurements from the active boot (`>= 19:39:52`) are separated from earlier Dec 19 boots and Dec 17 pre-hybrid `22H390` baselines.

---

## Executive Summary

The device is **not** thermally throttled (`Temperature = 31.79 °C`, `VirtualTemperature = 31.69 °C`, `ThermalPressure = 0`) and is calm when truly idle (`401` translation faults, `0` compressions, `1` decompression, `26` pageins over a 10 s idle window). However, real, measurable performance and churn problems exist across five layers:

1. **P0 — Live `GSSCred` crash loop & missing `kDefaultDeny` protections (`etc/lhook.deny` override bug):** The live `<jbroot>/etc/lhook.deny` contains only 3 lines (`irisind`, `irisin-install`, `irisin-cli`). Because `device/launchdhook/lhook.c:562-568` **replaces** `kDefaultDeny` when the file exists, `GSSCred` (plus `fairplayd`, `fairplayd.H2`, `diskarbitrationd`, `syslogd`, `usbmuxd`, `aslmanager`, `logd_helper`) gets injected and crashes with `EXC_BREAKPOINT / SIGTRAP` — **25 `.ips` reports on Dec 19**, looping every 10 s at boot and backing off to every 20 min (still firing at `22:23:19`).
2. **P0 — Active early-boot trace marker left armed on device:** `/usr/lib/.liter8-hybrid27-trace` is present on the live device (dated `Dec 18 19:07`), enabling `lhook` per-spawn `access`/`lstat` checks, `/private/var/tmp/h27-spawn.log` writes (`36,762` bytes, `288` `h27=1` entries, `29` heartbeat ticks), `/dev/console` writes, and the PID 1 heartbeat thread.
3. **P1 — Severe memory / compressor / Jetsam-idle-exit pressure on 3.67 GiB RAM with a 7.03 GiB DSC:** `228` of `716` `launchctl` jobs show last exit `-9` (`SIGKILL`). Physical RAM holds `713.6 MB` wired + `1,307.6 MB` active/inactive anonymous + `1,052.9 MB` file-backed + `498.0 MB` compressor (storing `1,384.8 MB`), leaving only **`29.7 MB` free** (`30%` free percentage per `memory_pressure`). Cumulative averages over ~3 h uptime are `225.7` compressions/s, `150.1` decompressions/s, `329.4` pageins/s, `367.7` reactivations/s, and `1,571.3` translation faults/s. The `24B156` `dyld_shared_cache` is **`7,025.83 MB`** (nearly 2× physical RAM) with only **`7.03%–11.96%` residency** (`494–840 MB`).
4. **P1 — Hook & spawn hot-path overhead (`lhook.c`, `l8hybrid27.c`, `l8roothidehooks.m`):**
   - `lhook.c:441,921` calls `l8_jbroot_discover_secondary()` on **every injected spawn** in RootHide mode, scanning all **`128`** entries of `/private/var/mobile/Containers/Shared/AppGroup`.
   - `lhook.c:492-524,562-568` re-opens and parses `etc/lhook.deny` on every spawn; `lhook.c:1061-1106` repeats marker `access`+`lstat` checks 3–5× per spawn; `lhook.c:909` calls `dlsym(..., "sandbox_extension_issue_file")` uncached on every spawn; `lhook.c:1769` logs every ElleKit load at **`os_log_error`** level.
   - `l8hybrid27.c:513-525` does **not** cache `jbroot` or marker state, calling `l8_jbroot_discover()` (`lstat(/private/var/jb)` + `opendir`/`readdir` over `Bundle/Application` + `lstat`) + `access` + `lstat` on every fallback path — including `SwapEnd` for non-DSC callers (`l8hybrid27.c:797,936`), which also incurs 2× Mach traps and uncached `IOObjectConformsTo()`. (For `24B156` DSC callers, `KernelHybridIOMFBResolver.swift:7-12` notes that intra-cache `BL` bypasses `DYLD_INTERPOSE`, so the kernel shim runs at 60 Hz instead.)
   - `l8roothidehooks.m:140-205` calls `dladdr()` via `l8_jbroot_from_dso()` (uncached, taking dyld locks) on every hooked `SpringBoard`/`lsd` call.
5. **P1 — Continuous polling daemons (`pfwatch` at 10 Hz + 1 Hz full PID scan, `ddiwatch` at 4 Hz):**
   - `device/photoforce/pfwatch.m:296-357` wakes **10×/s** (`36,000` wakeups/hr), running `kill` + `proc_pidpath` every `100 ms` and `proc_listpids` + `proc_pidpath` over all **`~301`** live PIDs every **`1.0 s`** (`~1.08M` syscalls/hr), plus polling `.liter8-reboot-request` every `2.0 s` (`pfwatch_reboot.h:48,155`). A stale `12.46 MB` `/private/var/mobile/pfwatch.log.1` also remains on disk.
   - `device/ddiwatch/ddiwatch.c:156-215` wakes **4×/s** (`14,400` wakeups/hr) indefinitely, even after DeveloperDiskImage services are already registered.
6. **P2 — Background indexing / CPU storms & lingering crashes:**
   - Pre-`19:39:52` boot Dec 19 saw 4× `coreduetd.cpu_resource` reports (`15:13`, `15:38`, `16:02`, `16:34`; `90 s` CPU over `98 s` = **92% CPU avg** via `CoreSpotlight -> SpotlightReceiver -> CoreDuet -> BiomeStorage`), 2× `locationd.cpu_resource` (`10:19`, `10:35`; plus `"locationd: Heartbeat underflow"` `0xd1510c8d`), and 1× `photoanalysisd.cpu_resource` (`19:18`; `90 s` over `122 s` = **74% CPU avg** via `PhotosGraph -> MediaMiningKit -> CoreData -> SQLite`). Zero `coreduetd.cpu_resource` reports occurred after the `19:39:52` boot (consistent with `KernelHybridVMFlagsResolver` fixing Spotlight index `mmap`).
   - Post-`19:39:52` boot still saw `Patcher` (`wiki.qaq.umbra.patcher`) crash 5+ times every ~12 min (missing `@loader_path/.jbroot/usr/lib/libroothide`), `mediaanalysisd` `SIGABRT` (`21:49:44`), `Files` `0x8BADF00D` watchdog kill (`22:18:40`, `22:19:27`), `chronod` `SIGABRT` (`19:40:11`), and `coreauthd` `SIGABRT` (`19:41:08`).

---

## 1. CPU & Daemon Thrashing

### Live System State
- `load average`: **`2.65, 2.52, 2.66`** (`22:38:47`), later **`2.37, 2.43, 2.61`** across 6 cores (`hw.ncpu = 6`).
- `launchctl list` summary: **`716`** total jobs, **`301`** running (`PID != -`), **`236`** with non-zero last exit status:
  - `0`: `480`
  - `-9` (`SIGKILL` / Jetsam / idle-exit): **`228`** (includes `SpringBoard`, `PosterBoard`, `InputUI`, `lsd`, `replayd`, `memory-maintenance`, `applekeystored`, `security.cryptexd`, `photoanalysisd`, `quicklook.ThumbnailsAgent`, `iconservicesagent`, `bird`, `cloudphotod`, `intelligenceplatformd`, `modelcatalogd`, `wiki.qaq.ighostvtd`, `gamecontrollerd`)
  - `-6` (`SIGABRT`): `3` (`com.apple.CoreAuthentication.daemon`, `com.apple.mediaanalysisd`, +1)
  - `1`: `3` (`com.apple.DragUI.druid`, `com.apple.webinspectord`, +1)
  - `255`: `1` (`com.apple.gpsd`, PID `2824`, running `6m40s`)
  - `-5` (`SIGTRAP`): `1` (`com.apple.GSSCred`)
- **Measurement limitation:** On this device `/bin/ps` reports `0.0` / `0` for `pcpu`, `pmem`, `rss`, `vsz`, and `cputime` (likely missing `proc_pidinfo` entitlement or libproc behavior), and `top`, `log`, `oslog`, `python3`, `lsof` are not installed. Live PID churn over the 10 s check showed `powerd` (51), `thermalmonitord` (68), `locationd` (79), `coreduetd` (183), and `chronod` (267) stable for `3h00m`; `backboardd` (2723) and `SpringBoard` (2725) both had elapsed time `13:04` (restarted ~`22:25`). Note that RootHide's `<jbroot>/usr/bin/ls` redirects `/usr/lib` and `/private/var/mobile/Library/Logs/CrashReporter`; stock `/bin/ls` and `/bin/cat` were used to inspect real paths.

### CrashReporter Inventory (`/private/var/mobile/Library/Logs/CrashReporter`, ~100 MB)

**Top Dec 19 `.ips` counts (all Dec 19 boots combined):**

| Count | Process | Notes |
| ---: | --- | --- |
| 26 | `locationd` (+ 2 `locationd.cpu_resource`) | `SIGBUS` (`KERN_PROTECTION_FAILURE`); `stacks-2026-12-19-111344.ips` reason `"locationd: Heartbeat underflow"` (`0xd1510c8d`) |
| 26 | `chronod` | Latest post-boot `19:40:11` (`SIGABRT`) |
| 25 | `replicatord` | |
| 25 | **`GSSCred`** | **Active crash loop this boot** (`19:40:33` → `22:23:19`, `EXC_BREAKPOINT / SIGTRAP`) |
| 24 | `WeatherPoster` | |
| 20 | `WeatherWidget` | |
| 19 | `networkserviceproxy` | |
| 18 | `remoted`, `identityservicesd`, `bluetoothd`, `cvmtl_one` | |
| 17 | `backboardd` | Latest `10:15:50` (`SIGSEGV` at `0x40000`) |
| 16 | `Preferences` | Post-boot: `19:44:06`, `19:52:20`, `19:54:02` |
| 14 | `intelligenceflowd`, `contextstored` | |
| 13 | `mDNSResponder`, `geod` | |
| 12 | `apsd` | |
| 11 | `cloudd`, `MTLCompilerService` | `MTLCompilerService` `10:15:20` (`SIGSEGV` at `0x0`) |
| 9 | `terminusd`, `ResetCounter` | |
| 8 | **`Patcher`** (`wiki.qaq.umbra.patcher`) | **Active post-boot crash every ~12 min** (`21:21:55`×4, `21:32:16`, `21:44:29`, `21:57:05`, `22:09:16`): missing `@loader_path/.jbroot/usr/lib/libroothide` |
| 7 | `PosterBoard` | |
| 6 | **`mediaanalysisd`** | Post-boot `21:49:44` (`SIGABRT`, `objc_exception_throw` / `__CFCSetMakeBit...`) |
| 5 | `ExcUserFault_iconservicesagent` | |
| 4 | **`coreduetd.cpu_resource`** | `15:13`, `15:38`, `16:02`, `16:34` (`~25 min` cadence prior to `19:39:52` boot) |
| 3 | `SpringBoard` | Latest `13:35:20` (`SIGTRAP`, `Abort Cause 1`) |
| 2 | **`Files`** | Post-boot `22:18:40`, `22:19:27` (`FRONTBOARD` `0x8BADF00D` scene-update watchdog kill) |
| 1 | `coreauthd` | Post-boot `19:41:08` (`SIGABRT`, `objc_exception_throw`) |
| 1 | `photoanalysisd.cpu_resource` | `19:18:11` (prior to `19:39:52` boot) |

*(Also 5× `probe_tungsten_mtl-2026-12-19-2240*.ips` appeared during concurrent testing around `22:40`.)*

### Root Cause of Active `GSSCred` Crash Loop (Verified)
- `GSSCred-2026-12-19-222319.ips` shows `GSSCred` loaded **`/usr/lib/lhook`**, **`/usr/lib/l8hybrid27.dylib`**, **`roothideinit.dylib`**, **`libinjector.dylib`**, and **`libroothide.dylib`**, then died with `EXC_BREAKPOINT / SIGTRAP` (`code=5`).
- Launch timestamps follow launchd's exact exponential backoff: `19:40:33`, `19:40:39`, `19:40:48`, `19:40:58`, `19:41:08`, `19:41:18`, `19:41:28`, `19:41:38`, `19:41:48`, `19:41:58`, `19:42:09`, `19:42:19`, `19:42:39`, `19:43:19`, `19:44:39`, `19:47:19`, `19:52:39`, `20:03:19`, `20:23:19`, `20:43:19`, `21:03:19`, `21:23:19`, `21:43:19`, `22:03:19`, `22:23:19`.
- **Code root cause:** On device, `<jbroot>/etc/lhook.deny` contains only:
  ```
  irisind
  irisin-install
  irisin-cli
  ```
  In `device/launchdhook/lhook.c:562-568`, when `etc/lhook.deny` exists, `denied_by_file_at()` returns `0` or `1` (never `-1`), **completely replacing `kDefaultDeny`** (`lhook.c:156-163`):
  ```c
  int base_denied = (from_file >= 0) ? from_file : name_in(kDefaultDeny, base);
  ```
  Consequently, `GSSCred` (explicitly documented in `lhook.c:154-155` as trapping in `os_log_set_client_type`), `fairplayd`, `fairplayd.H2`, `diskarbitrationd`, `syslogd`, `usbmuxd`, `aslmanager`, `logd_helper`, `mobile_obliterator`, and `restored_external` are **all unprotected** on the live device. Meanwhile, `device/launchdhook/lhook.deny` already lists those names, and `device/launchdhook/install-sshrd.sh:89-93` only appends a fixed subset when upgrading an existing file.

---

## 2. Memory & Jetsam Pressure

### Live Memory Telemetry (`hw.memsize = 3,942,432,768` bytes / `240,627` × 16 KB pages = 3.67 GiB)

| Metric | Initial (`22:38:47`) | `VM1` | `VM2` (+10 s idle) | `VM2` size (MB) | ~3 h avg rate |
| --- | ---: | ---: | ---: | ---: | ---: |
| Pages free | 2,399 | 1,264 | 1,901 | **29.7 MB** | — |
| Pages active | 73,753 | 76,145 | 75,815 | 1,184.6 MB | — |
| Pages inactive | 73,926 | 74,089 | 74,417 | 1,162.8 MB | — |
| Pages speculative | 1,682 | 1,507 | 845 | 13.2 MB | — |
| Pages wired down | 45,909 | 45,670 | 45,670 | **713.6 MB** | — |
| Pages purgeable | 1,623 | 923 | 915 | 14.3 MB | — |
| File-backed pages | 67,020 | 68,045 | 67,388 | 1,052.9 MB | — |
| Anonymous pages | 82,341 | 83,696 | 83,689 | 1,307.6 MB | — |
| Stored in compressor | 91,202 | 88,629 | 88,628 | **1,384.8 MB** | — |
| Occupied by compressor | 32,700 | 31,873 | 31,873 | **498.0 MB** | — |
| Translation faults | 15,829,624 | 16,969,345 | 16,969,746 | — | **1,571.3/s** |
| Copy-on-write | 642,146 | 820,266 | 820,336 | — | 76.0/s |
| Zero filled | 6,713,828 | 6,901,634 | 6,901,678 | — | 639.0/s |
| Reactivated | 3,956,708 | 3,971,167 | 3,971,167 | — | **367.7/s** |
| Purged | 398,862 | 400,430 | 400,440 | — | 37.1/s |
| Compressions | 2,434,891 | 2,437,919 | 2,437,919 | — | **225.7/s** |
| Decompressions | 1,615,183 | 1,620,646 | 1,620,647 | — | **150.1/s** |
| Pageins | 3,542,175 | 3,557,254 | 3,557,280 | — | **329.4/s** |
| Pageouts | 52,230 | 52,599 | 52,599 | — | 4.9/s |
| Swapins / Swapouts | 0 / 0 | 0 / 0 | 0 / 0 | 0.0 MB | 0/s |

- `memory_pressure`: `System-wide memory free percentage: 30%`.
- `kern.maxproc = 2000`, `kern.maxvnodes = 10000` (`61.60%–70.58%` vnodes available across `.ips` reports; `10000` soft limit / `20000` max).
- **Observer effect caveat:** Between `22:38:47` and `VM1`, `Translation faults` jumped by `+1.14M`, `COW` by `+178k`, and `Pageins` by `+15.1k` while concurrent diagnostic/probe tools (including `spindump` PID `4753`) ran over SSH. In the subsequent clean 10 s idle window (`VM1 → VM2`), deltas were minimal (`+401` faults, `0` compressions, `+1` decompression, `+26` pageins).
- **JetsamEvent logs:** Only **1** `JetsamEvent` exists (`JetsamEvent-2026-12-17-104637.ips`, from pre-hybrid `22H390`, `largestProcess: kernel_task`). Zero `JetsamEvent` files were written during the Dec 19 hybrid `24B156` boots — yet **`228`** launchd jobs carry last exit `-9`. This indicates heavy background/idle Jetsam exit churn (`EnablePressuredExit` / low `InactiveHardMemoryLimit: 6 MB` default) rather than single catastrophic OOM panics.

### JetsamProperties Selection: `D331p` (`22H390`) vs `D431` (`24B156`, active)
> **Correction (2026-12-30):** Live `launchctl print` later showed `"iPhone12,5"` did **not** load `D431.plist` because `24B156` `/sbin/launchd` formats `com.apple.jetsamproperties.%s.plist` directly from the token; daemons ran at priority `30` with `(unlimited)` limits until `"iPhone12,5"` was replaced with `"D431"` in Round 17. See [ROUND17_DDI_JETSAM_CAMERA_EARLY_LOCALAUTH](ROUND17_DDI_JETSAM_CAMERA_EARLY_LOCALAUTH.md).

On device, `/System/Library/LaunchDaemons/` contains `D321`/`D331`/`D331p` (iOS `18.7.12`, ~120.9 KB each, backed up as `.liter8-hybrid27-orig`) and `D421`/`D431` (iOS `27.2.1`, ~129.7 KB each). Because `<jbroot>/.liter8-hybrid27-product` does **not** exist on device, `lhook.c:1207` and `l8hybrid27.c:108` synthesize `hw.jetsam_properties_product_type = "iPhone12,5"`, selecting **`com.apple.jetsamproperties.D431.plist`** (4 GB A13 iPhone 11 Pro Max, iOS 27.2.1). *(Note: `sysctl` from an uninjected SSH shell reports `unknown oid`, which is expected since only `launchd` and injected processes see the interposer.)*

Direct `plistlib` diff of `D331p.plist` vs `D431.plist`:

| Section / Key | `D331p.plist` (`22H390`) | `D431.plist` (`24B156`, active) |
| --- | ---: | ---: |
| `V4.Daemon.Override` count | 592 | **664** (+72 iOS 27 daemons) |
| `V4.Extension.Override` count | 153 | **173** |
| `V4.XPCService.Override` count | 92 | **119** |
| `Global.OSLogRateLimit` | absent | **64** (added globally) |
| `System.Override.Global.UserReclaimableLimit` | 62 | 61 |
| `System.Override.Global.DarkBootSystemUIHardLimit` | 150 | 250 |
| `App`/`SystemApp` `MallocLargeCache` | absent | **`False`** |
| `com.apple.SpringBoard` Active/InactiveSoft | 400 / 310 MB | **500 / 500 MB** (+100 / +190 MB) |
| `com.apple.iconservices.iconservicesagent` ActiveSoft | 20 MB | **200 MB** (+180 MB) |
| `com.apple.replayd` ActiveSoft | 37 MB | **150 MB** (+113 MB) |
| `com.apple.searchd` ActiveSoft (Priority) | 50 MB (140) | **90 MB (80)** (+40 MB) |
| `com.apple.audiomxd` InactiveHard | 40 MB | **65 MB** (+25 MB) |
| `com.apple.intelligenceflowd` InactiveHard | 50 MB | **70 MB** (+20 MB) |
| `com.apple.appstored` ActiveSoft | 30 MB | **50 MB** (+20 MB) |
| `com.apple.routined` ActiveHard | 24 MB | **40 MB** (+16 MB) |
| `com.apple.mediaserverd` | 2200 MB | **absent** (split in iOS 27) |
| `com.apple.cameracaptured` ActiveSoft | 1900 MB | 1900 MB |
| `com.apple.mediaanalysisd` ActiveSoft/InactiveHard | 400 / 60 MB | 400 / 60 MB |
| `com.apple.photoanalysisd` ActiveSoft/InactiveHard | 160 / 30 MB | 160 / 30 MB |

**Assessment:** `D431.plist` is **strictly better matched** to `24B156` userland than `D331p.plist` (it includes all 72 new iOS 27 daemon entries, `OSLogRateLimit: 64`, `MallocLargeCache: False`, and prevents premature kills of `SpringBoard`, `iconservicesagent`, `replayd`, and `audiomxd`). However, **`iPhone11,6` shares `D431`'s 4 GB-era budgets while carrying `714 MB` wired + `498 MB` compressor + a `7.03 GiB` DSC**, so simultaneous spikes (`SpringBoard` 500 + `mediaanalysisd` 400 + `photoanalysisd` 160 + `iconservicesagent` 200 + `replayd` 150 = `1.41 GB` on top of `1.21 GB` wired+compressor) quickly force background daemons (`InactiveHardMemoryLimit: 6 MB` default) into `-9` exit-and-respawn churn. **Do not** blindly switch `.liter8-hybrid27-product` to `D331p`; that would worsen `SpringBoard`/`iconservicesagent`/`replayd` kills. Only tuning specific non-critical background daemon ceilings (or verifying `com.apple.PosterBoard` / `D331p`-specific entries) would help safely.

---

## 3. Hook & Interposer Hot-Path Audit

| Component | File & Lines | Finding | Hot-Path Cost | Severity |
| --- | --- | --- | --- | --- |
| **`lhook.c`** | `device/launchdhook/lhook.c:441,921`, `device/common/l8_jbroot.h:401-473` | `make_child_env_opts()` calls `resolve_roothide_rw_target()` → `l8_jbroot_discover_secondary()` on **every injected spawn** in RootHide mode with **no cache**. | `opendir` + `readdir` over **all `128` entries** in `/private/var/mobile/Containers/Shared/AppGroup` + `lstat` + `closedir` per spawn | **P1** |
| **`lhook.c`** | `device/launchdhook/lhook.c:492-524,562-568` | `denied_at()` re-opens/reads/parses `<jbroot>/etc/lhook.deny` via `fopen`/`fgets`/`fclose` on every spawn **and** replaces `kDefaultDeny` instead of merging it. | 1× file open+read+close per spawn; live **`GSSCred` crash loop** (25 crashes Dec 19) | **P0** |
| **`lhook.c`** | `device/launchdhook/lhook.c:1061-1067,1084-1109` | Repeated `hybrid27_trusted_marker_at()` / `hybrid27_dylib_trusted()` / `hybrid27_should_inject()` calls inside `spawn_common()` (`access` + `lstat` repeated 3–5× per spawn). | ~10–14 redundant stat/access syscalls per spawn | **P2** |
| **`lhook.c`** | `device/launchdhook/lhook.c:1062-1067,1087,1109,1117,1129,1135,715-727` | Live device has `/usr/lib/.liter8-hybrid27-trace` armed (`Dec 18 19:07`), enabling PID 1 console writes, `/private/var/tmp/h27-spawn.log` open/write/close (`36,762` B, `288` enters, `29` heartbeats), and heartbeat thread. | File I/O + `/dev/console` writes during boot & first 300 spawns; ongoing marker `access`/`lstat` on every spawn | **P0** |
| **`lhook.c`** | `device/launchdhook/lhook.c:909,934` | `dlsym(RTLD_DEFAULT, "sandbox_extension_issue_file")` is uncached, and up to 3 fresh sandbox extensions are minted per injected spawn even for the same `jbroot` / AppGroup path. | 1× `dlsym` + 3× kernel sandbox extension allocations per spawn | **P2** |
| **`lhook.c`** | `device/launchdhook/lhook.c:1101-1107` | Over-broad `l8hybrid27.dylib` injection: inserted into **every** non-denied non-user-container process (`h27-spawn.log` shows `288/288` early-boot spawns got `h27=1`, incl. `init_featureflags`, `tzinit`, `prng_seedctl`, `sysstatuscheck`, `FinishRestoreFromBackup`, `finish_demo_restore`, `launchd_cache_loader`, `init_exclavekit`, and `xpcproxy` with co-inserted `lhook`). | Extra dyld image load + constructor env scan (`_NSGetEnviron`) + 5 `__DATA,__interpose` stubs per daemon spawn | **P1** |
| **`lhook.c`** | `device/launchdhook/lhook.c:1769` | Logs `"Liter8: ElleKit loaded pid=%d executable=%{public}s"` at **`os_log_error`** level on every single ElleKit load. | Unconditional error-level `logd` persistence on every injected process launch | **P2** |
| **`l8hybrid27.c`** | `device/hybrid27fix/l8hybrid27.c:147-172,513-525,797,828,885,936,962` | **No caching of `jbroot` or marker state.** Every fallback check calls `l8_jbroot_discover()` (`lstat(/private/var/jb)` + `opendir`/`readdir` over `Bundle/Application` [`6` entries now, scales linearly with installed apps] + `lstat` + `closedir`) + `access` + `lstat`. On EPERM/ENOENT also calls `dlsym(RTLD_DEFAULT, "liter8_jbroot_path")`. | Full directory scan + 3–4 FS syscalls per `SwapEnd` (external callers), `aks_unlock_bag`, `sysctlbyname` (`ENOENT`), and `dlopen("ave.videoencoder")` | **P1** |
| **`l8hybrid27.c`** | `device/hybrid27fix/l8hybrid27.c:733-751,763-816,910-953` | `IOMFB::_kern_SwapEnd` shim (when reached by out-of-DSC callers): (1) traps to kernel with `0x6e0` struct and fails with `kIOReturnBadArgument`, (2) runs uncached `l8hybrid27_marker_enabled()`, (3) calls uncached `IOObjectConformsTo()` (1–4 IOKit IPC traps), (4) `memset`s `1,300` B + `memcpy`s `850` B, (5) traps to kernel a **second** time. **Important nuance:** per `KernelHybridIOMFBResolver.swift:7-12`, `24B156` DSC `IOMobileFramebuffer::_kern_SwapEnd` calls `IOConnectCallStructMethod` via direct intra-cache `BL`, bypassing `DYLD_INTERPOSE`, so `backboardd`'s 60 Hz frame loop executes the **kernel** shim, not this userland path. | Double Mach trap + `opendir` + IOKit IPC for any non-DSC caller (no steady-state 60 Hz impact verified for `backboardd` DSC callers) | **P2** |
| **`l8roothidehooks.m`** | `device/roothidehooks/l8roothidehooks.m:140-205,474-787` | `l8_rh_get_jbroot()` does **not** cache `jbroot`: invokes `dladdr()` via `l8_jbroot_from_dso()` (takes dyld lock) on every hooked `SpringBoard` (`snapshotContainerPath`, `openApplication`, `CMWakeGestureManager`) and `lsd` (`_LSURLOverride`, `getIsURL`, `canOpenURL`, `openApplication`, `openURL`) call, falling back to `l8_jbroot_discover()`. | dyld lock + `lstat` per call in `SpringBoard` and `lsd` | **P1** |
| **`lhook_blacklist.h`** | `device/launchdhook/lhook_blacklist.h:847-960,1395-1470,1566-1629` | Good: caches `roothide.blacklist` and `RootHideConfig.plist` by `(dev, ino, size, mtime, ctime)`. Gap: when bundle-ID lookup is needed (active on device because `RootHideConfig.plist` has `com.lemon.lvoverseas: true`), `lhook_read_bundle_id()` re-opens and parses up to `256 KB` `Info.plist` on every check with no `(bundle_path, mtime)` cache. | Repeated `Info.plist` open/read/parse for containerized apps | **P2** |
| **`l8cfprefshook.m`** | `device/cfprefshook/l8cfprefshook.m:185-208,237-279` | Properly caches `jbroot` (`g_jbroot_ready`). Per-call `lstat` on `.liter8-cfprefsd-hook`. Fails closed and stays **dormant on `T8020` PPL** without `.liter8-cfprefsd-hook-allow-ppl` (no steady-state overhead when dormant). | Negligible (dormant on `T8020` unless explicitly overridden) | Info |
| **`l8localauth` / `l8ctkd` / `l8files` / `l8persona` / `l8icloud` / `l8cdp` / `l8act` / `l8keychain`** | `device/localauthfix/l8_hooking.h:90-108`, `device/sepctkd/l8ctkd.m:85,136`, `device/filesfix/l8files.m:309,325`, `device/personafix/l8persona.m:102,116`, `device/icloudfix/l8icloud.m:124,154`, `device/cdpfix/l8cdp.m:90,117`, `device/realactfix/l8act.m:61,76`, `device/keychainprobe/l8keychain.m:196-213` | Properly cache `jbroot` (via `l8_jbroot_from_dso` once) and `l8keychain` caches the 32-byte master key (`gHaveMaster`). All still do per-call `lstat(marker_path)` so marker removal disables hooks live without rebooting. *(Note: repo directories are `localauthfix/`, `keychainprobe/`, `sepctkd/` — no `localauth/`, `keychain/`, or `ctkdfix/`.)* | ~1 `lstat` per intercepted call (no `opendir` scan) | OK |

*(Note: `lhook.c:1680-1771` loads `roothideinit.dylib` + `TweakLoader.dylib` only for non-denied processes when `.lhook_enabled` matches boot UUID. On the live device, `TweakInject/` holds 13 `l8*` dylibs plus `PreferenceLoader.dylib`, `SpeedAds2k26.dylib`, and `iCleanerProCrack.dylib`.)*

---

## 4. Graphics, Compositor, Metal, Thermal & Kernel Patches

### Live Display, GPU & Thermal State
- **`AppleSmartBattery`**: `Temperature = 3179` (`31.79 °C`), `VirtualTemperature = 3169` (`31.69 °C`).
- **`ThermalPressure`**: `0` across all captured CPU resource reports (`coreduetd`, `photoanalysisd`, `locationd`).
- **`AppleCLPC`** (`com.apple.driver.AppleT8020CLPCv3`): active (`busy 0 (70 ms)`), 6 CPU cores (`#cpu-core-mask-cluster-0 = 15`, `cluster-1 = 48`), 3 active `AppleCLPCUserClient`s.
- **`AGXAcceleratorG11P_B0`**: active (`busy 0 (578 ms)`), `num_cores=4`, `num_gps=2`, `gpu_gen=11`, **19 active `AGXDeviceUserClient`s**, `AGXFirmwareKextG11PRTBuddy` active. `AGXMetalA12.bundle` donor is restored (182 donor entries in `/usr/lib/.liter8-hybrid27-donor.state`, including `AGXMetalA12`, `ds.g11p`, `ei_rt/metal_rt/metal_rt_precise/raytracing_rt/vft_rt.metallib`, and `MTLCompiler.framework/Versions/{32023,32024}/libmetal_boundscheck.a`).
- **`AppleCLCD`**: active (`busy 0 (254 ms)`), `IOMFB_KTRACE_API_VERSION = "3.1"`, `IOMFB Debug Info = {}`, `QoSDebug = 0`, `DebugUInt32 = 0`, `SupportsAOTPowerSaving = No`, `SupportsAOT1HzOptimizations = No`, `APTLimitRefreshRate = No`, `IOMFBBrightnessLevel = 44`.
- **Shader caches:** `/private/var/mobile/Library/Caches/com.apple.metalfe` is present (empty/2 entries); `com.apple.WebKit.GPU` and `com.apple.ANECompilerService` exist. `MTLCompilerService` had 3 running instances (`2676`, `2738`, `2745`) and **11 crashes on Dec 19** (`SIGSEGV` at `0x0`, e.g., `10:15:20`).

### Kernel `boot-hybrid-sep` & Boot-Args Audit
- **Live `kern.bootargs`:** `-v debug=0x2014e launchd_unsecure_cache=1 wdt=-1` (hardcoded in `Sources/Liter8Core/Resolvers/iBoot/IBSSBootArgsResolver.swift:46`).
  - `debug=0x2014e` enables `DB_PRT` (`0x2`), `DB_NMI` (`0x4`), `DB_KPRT` (`0x8`), `DB_ARP` (`0x40`), `DB_LOG_PI_SCRATCH` (`0x100`), and `DB_REBOOT_POST_CORE` (`0x20000`). `DB_PRT`/`DB_KPRT` route kernel printfs to console/serial during boot and error paths (useful for debugging, minor overhead when verbose prints occur).
  - `-v` renders verbose boot text (boot time only).
  - `wdt=-1` disables the hardware watchdog (prevents watchdog resets on hangs — diagnostic setting, not a throughput loss).
- **No kernel `IOLog`/`kprintf` spam added by `KernelHybrid*` resolvers.** In fact, `KernelSEPResolver.swift:83` *silences* an `IOLog` call, and `KernelHybridCoreCaptureResolver.swift:419` only *anchors* on an existing `IOLog`.
- **`KernelHybridIOMFBResolver.swift:305-325` (60 Hz path):** Handles `24B156` `0x6e0 → 0x514` `SwapEnd` translation in place inside the kernel. Lines `316-318` zero `[0x352..0x513]` (`450` bytes) **one byte at a time** (`strb wzr, [x12], #1; cmp; b.lo`), executing 450 iterations (~1,350 instructions) per frame — negligible in absolute terms (~0.5–1 µs/frame, ~0.006% of a single core at 60 Hz), though a 16-byte `stp xzr, xzr` loop would cut it to 28 iterations (~16× fewer loop ops).
- **`KernelHybridVMFlagsResolver.swift:3-68`:** Allows `VM_FLAGS_GUARD_OBJECT_OPTOUT` (`0x00400000`) in 5 `vm_allocate`/`vm_map` mask checks. Directly targets the `SpotlightIndex:_open_index_file` → `mach_vm_allocate` failure that previously caused `searchd` / `assetsd` / `maild` retry loops and `coreduetd.cpu_resource` (90 s CPU storms).
- **`KernelHybridIOGPUResolver.swift:17-38`:** Clean selector remap (`sel >= 6`, `+1`), `s_new_command_queue` size guard, `s_submit_command_buffers` zero-init of `scalarOutput[0]`, and `s_new_resource` epilogue `+8` struct shift — no caching disabled, no extra traps, no locks added.
- **Unverified on device:** Actual 60 Hz compositor frame-drop rate / `CAContext` commit latency and `AGXMetalA12` shader cache hit rate were **not** directly measurable without launching instrumented apps or `oslog`/`CoreAnimation` signposts.

---

## 5. `dyld` Shared Cache & Cryptex

- **Location & layout:** `/System/Library/Caches/com.apple.dyld/` does **not** exist; the DSC lives at **`/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld/`** (`85` files, `14,394,944` 512-byte blocks ≈ **`7.03 GiB`** / `7,025.83 MB` reported by microstackshots).
  - Modified subcaches on device: `.01` (`Dec 18 19:04`), `.07` (`Dec 18 19:05`), `.13` (`Dec 18 19:05`), `.17` (`Dec 18 19:06`), **`.19`** (`Dec 19 13:24`, **`131,432,448` B / `125 MB`**, mode **`-rw-r--r--`** vs `-rwxr-xr-x` on `.01`–`.18`).
  - No standalone `.map` file is present (consistent with iOS 27 split subcache format); `/private/var/db/dyld/` and `/private/var/mobile/Library/Caches/com.apple.dyld/` do not exist.
- **Residency (measured across Dec 19 microstackshots):**
  - `coreduetd` (`16:34`): **`7.31%` (`513.48 MB / 7,025.83 MB`)**
  - `photoanalysisd` (`19:18`): **`7.03%` (`494.02 MB / 7,025.83 MB`)**
  - `locationd` (`10:35`): **`11.96%` (`840.17 MB / 7,025.83 MB`)**
- **Impact:** Because the `24B156` DSC (`7.03 GiB`) is **1.9× larger than total usable RAM (`3.67 GiB`)**, ~88–93% of the shared cache is unmapped/evicted at any time. This directly explains the high cumulative pagein rate (`329.4/s` average over ~3 h) and `Files`'s `0x8BADF00D` scene-update watchdog kills (`22:18:40`, `22:19:27`) when cold-launching heavy UI stacks under memory pressure — compounded by `lhook` loading `roothideinit.dylib` + `libinjector.dylib` + `libroothide.dylib` + `TweakLoader.dylib` + `l8hybrid27.dylib`.
- **Unverified:** Direct app cold-launch wall-clock timings and dyld closure cache hit/miss counters were **not** measured (no `oslog` / launch harness run in read-only mode).

---

## 6. Storage, I/O & Background Indexing

- **Disk capacity (`df -h`):** `/` `22 GiB` used (`11%`, `192 GiB` avail, APFS sealed RO), `/private/var` `17 GiB` used (`9%`), `/private/preboot` `7.2 GiB` used (`4%`), `/private/var/hardware` `47 MiB` (`44%`). No low-space pressure (`>192 GiB` free, low threshold `150 MB`).
- **Stale diagnostic bloat:**
  - `/private/var/mobile/pfwatch.log.1`: **`12.46 MB`** (`Dec 17 21:55`) + active `pfwatch.log` (`78.4 KB`).
  - `/private/var/mobile/Library/Logs/CrashReporter/`: **`~100 MB`** of `.ips` logs.
  - `/private/var/tmp/h27-spawn.log`: `36.8 KB` (actively armed via `/usr/lib/.liter8-hybrid27-trace`).
- **Background indexing & resource storms (Dec 19):**
  - **`coreduetd.cpu_resource` (4× pre-`19:39:52` boot: `15:13`, `15:38`, `16:02`, `16:34`):** `90 s` CPU in `98 s` (**92% avg**) `On Behalf Of: [198] (dasd [88])`. Heaviest stack: `CoreSpotlight → SpotlightReceiver → CoreDuet → BiomeStreams → BiomeStorage → Foundation`. **0 occurrences after `19:39:52` boot** (strongly consistent with `KernelHybridVMFlagsResolver` resolving the Spotlight index `mmap` failure).
  - **`photoanalysisd.cpu_resource` (`19:18:11`, pre-`19:39:52` boot):** `90 s` CPU in `122 s` (**74% avg**), `PhotosGraph → MediaMiningKit → PhotosIntelligence → Photos → CoreData → libsqlite3`. Currently running (PID `1858`, last exit `-9`).
  - **`locationd.cpu_resource` (`10:19`, `10:35`):** `90 s` CPU in `142 s` (**63% avg**), footprint `11.75 MB`, plus `stacks-2026-12-19-111344.ips` `"locationd: Heartbeat underflow"`. Currently PID `79` (stable `3h00m23s`).
  - **`mediaanalysisd`:** PID `2242`, last exit `-6` (`SIGABRT` at `21:49:44` post-boot via `objc_exception_throw`).
  - **Also running:** `suggestd` (`211`), `duetexpertd` (`270`), `AssetCacheLocatorService` (`321`), `spotlightknowledged.updater` (`149`), `coreduetd` (`183`).
  - **Dec 17 pre-hybrid `diskwrites_resource` history** (baseline context, *not* current boot): `SpringBoard` (`1,073.83 MB` / `34,562 s`), `cloudd` (`×2`), `nsurlsessiond`, `biomesyncd`, `assetsd` (`Dec 18 05:22`).
- **Liter8 watcher daemons (always-on polling overhead):**
  - **`pfwatch`** (PID `44`, `3h00m+`, `device/photoforce/pfwatch.m:296-357`):
    - **`10 Hz`** main loop (`sleep_us = 100000` = `36,000` wakeups/hr), executing `kill(pid, 0)` + `proc_pidpath` every `100 ms`.
    - **`1 Hz`** full process table scan (`idle_ticks >= 10` → `proc_listpids(PROC_ALL_PIDS, ...)` + `proc_pidpath()` on every live PID ≈ `301` syscalls/s ≈ **`1.08M` syscalls/hr**).
    - **`0.5 Hz`** `open("/private/var/mobile/.liter8-reboot-request", O_RDONLY | O_NOFOLLOW | O_NONBLOCK)` (`device/photoforce/pfwatch_reboot.h:48,155` = `1,800` opens/hr).
    - `pfwatch.log` also records `remote mutation: PASS` after `6 suppressed identical failures` on `PosterBoard` PID `2730`.
  - **`ddiwatch`** (PID `75`, `3h01m+`, `device/ddiwatch/ddiwatch.c:156-215`):
    - **`4 Hz`** loop (`usleep(250000)` = `14,400` wakeups/hr) calling `access()` **indefinitely**, even when `registered == true`.

---

## 7. Ranked, Clean Optimization Recommendations

| Rank | Priority | Target | Concrete Change | Expected Benefit | Risk / Notes |
| ---: | :---: | --- | --- | --- | --- |
| 1 | **P0** | `device/launchdhook/lhook.c:562-568` + live `<jbroot>/etc/lhook.deny` | **Union** `kDefaultDeny` with `etc/lhook.deny` (or restore full `device/launchdhook/lhook.deny` on device and merge cleanly in `install-sshrd.sh` / `finalize.sh`, keeping an explicit allow-syntax like `!name` only if operators need to override a default). | Eliminates active `GSSCred` crash loop (`25` crashes/day) and restores `fairplayd`, `diskarbitrationd`, `syslogd`, `usbmuxd`, `logd_helper` protection immediately. | Verify no workflow expects injecting `kDefaultDeny` entries. |
| 2 | **P0** | Live `/usr/lib/.liter8-hybrid27-trace` | Remove the debug trace marker on non-debug boots (and clean `/private/var/tmp/h27-spawn.log` and stale `12.46 MB` `/private/var/mobile/pfwatch.log.1`). | Stops PID 1 console writes, heartbeat thread, per-spawn trace `access`/`lstat`, and log file I/O. | Keep opt-in for bring-up debugging only. |
| 3 | **P1** | `device/launchdhook/lhook.c:441,909,921,1061-1109,1769` | (a) Cache validated `secondary` AppGroup path in `g_cached_secondary` (invalidated only if `lstat` fails) instead of scanning all `128` entries of `Shared/AppGroup` on every injected spawn. (b) Cache `sandbox_extension_issue_file` via `pthread_once`. (c) Compute `pid1_active` / `dylib_trusted` / `jbroot_marker_active` once per `spawn_common()` call. (d) Downgrade `lhook.c:1769` from `os_log_error` to `os_log_debug` (or gate on `.lhook_debug`). (e) Optionally cache `etc/lhook.deny` by `(dev, ino, size, mtime, ctime)` matching `lhook_blacklist.h`. | Cuts ~130+ directory/stat syscalls per injected spawn, removes unconditional `logd` error spam, lowers PID 1 contention during app/daemon bursts. | Preserve fail-closed conflict checks on cache miss / EEXIST; validate with `lhook-roothide-tests.py`. |
| 4 | **P1** | `device/hybrid27fix/l8hybrid27.c:147-172,513-525,733-751,1101` + `lhook.c:1101-1106` | (a) Cache validated `jbroot` once per process (as `l8cfprefshook.m:185-208` and `l8ctkd.m` already do), and cache `IOObjectConformsTo` classification per `(connection)` port (or check `selector`/size first and cache marker with a short TTL or single `lstat` on cached path — no `opendir`). (b) Narrow `lhook.c`'s `add_hybrid27` target list from "every non-user-container process" to processes needing `hw.jetsam_properties_product_type`/`hw.mempath`, `AppleKeyStore`, `IOMFB`, or `ave.videoencoder` (excluding early-boot one-shots like `tzinit`, `prng_seedctl`, `init_featureflags`). | Eliminates per-call `opendir`/`readdir` over `Bundle/Application` and unnecessary dylib loads across hundreds of daemon spawns. | Verify no unlisted iOS 27 daemon relies on `l8hybrid27.dylib` before narrowing `add_hybrid27`. |
| 5 | **P1** | `device/photoforce/pfwatch.m:296-357` & `device/ddiwatch/ddiwatch.c:156-215` | Replace `pfwatch`'s `10 Hz` loop + `1 Hz` full `proc_listpids`/`proc_pidpath` scan with **`kqueue` (`EVFILT_PROC`, `NOTE_EXIT`)** on the repaired `PosterBoard` PID + **`EVFILT_VNODE`** (or `5–10 s` backoff) for `.liter8-reboot-request` (and a slower fallback only when `PosterBoard` is absent). In `ddiwatch`, sleep `5 s` (or wait via `kqueue`/notify) once `registered == true`. | Drops `~50,400` idle wakeups/hr and `~1.08M` `proc_pidpath` syscalls/hr to near zero, improving idle CPU and battery life. | Keep fast `10 ms` retry during initial `PosterBoard` startup race; verify reboot-request latency remains `<= 2 s` if using `EVFILT_VNODE` on parent dir or 2 s poll. |
| 6 | **P1** | `device/roothidehooks/l8roothidehooks.m:140-205` & `device/launchdhook/lhook_blacklist.h:811-837` | Cache `l8_jbroot_from_dso()` once per process via `pthread_once` in `l8roothidehooks.m` (still doing only `lstat(marker)` per call). Optionally add a small bounded `(bundle_path, dev, ino, mtime) -> bundle_id` cache in `lhook_blacklist.h`. | Removes repeated dyld lock acquisition (`dladdr`) and repeated `Info.plist` parses in `SpringBoard` and `lsd`. | Keep live marker revocation via `lstat(marker)` per call. |
| 7 | **P2** | `device/sshrd_hybrid_transplant.sh` / `.19` subcache mode & `Patcher` / `mediaanalysisd` / `Files` | Normalize `dyld_shared_cache_arm64e.19` mode to `0755` for parity with `.01`–`.18`. Fix or remove the crashing `Patcher` app (`wiki.qaq.umbra.patcher` missing `libroothide`, crashing every ~12 min). Investigate `mediaanalysisd` (`21:49:44` `SIGABRT`), `Files` (`0x8BADF00D` watchdog kill), and `coreauthd` (`19:41:08` `SIGABRT`) separately (outside this perf audit). | Stops recurring crash-report generation and background CPU/I/O waste. | Separate root-cause debugging required for `mediaanalysisd`, `Files`, and `coreauthd`. |
| 8 | **P3** | `Sources/Liter8Core/Resolvers/Kernel/KernelHybridIOMFBResolver.swift:316-318` | Replace byte-by-byte zeroing loop (`strb wzr`, 450 iterations/frame) with 16-byte `stp xzr, xzr` loop (28 iterations + 2-byte tail). | Micro-optimization (~16× fewer loop instructions per 60 Hz `SwapEnd`; <0.01% CPU absolute). | Low priority; only touch alongside other IOMFB shim changes and re-verify exact-build fixtures. |
| 9 | **P3** | `IBSSBootArgsResolver.swift:46` (release/daily profile) | Consider an opt-out/daily boot-arg variant dropping `DB_PRT`/`DB_KPRT` once bring-up stabilizes (keep `-v debug=0x2014e` for debug boots). | Avoids console/serial printf overhead on error paths during daily use. | Do **not** remove `wdt=-1` or debug flags until hang/panic stability is proven on hardware. |

---

## What Could Not Be Verified

- Per-process real-time CPU%, RSS, VSZ, and cumulative CPU time (`/bin/ps` returned `0.0`/`0` for all processes; `top` and `lsof` are unavailable).
- Live `oslog` / `log show` stream (missing binaries) for `sandbox_extension` denials, `dyld` errors, and `os_log_error` emission rates.
- App cold-launch wall-clock latency, `dyld` closure hit rates, and `backboardd` 60 Hz frame-time / dropped-frame histogram (read-only audit; no UI/app launch automation performed).
- Current boot (`>= 19:39:52`) recurrence of `coreduetd.cpu_resource` and `photoanalysisd.cpu_resource` over a full 24-hour duty cycle (only ~3 hours elapsed at capture time).
- Exact `hw.mempath` value stored inside PID 1 `launchd` (inaccessible from uninjected SSH shell).
