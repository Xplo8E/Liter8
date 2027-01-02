# Round 9: proactive daemon, log and telephony hunt

Read-only audit of system daemons, `launchctl`, unified logs, `dmesg` and
telephony/CarrierSpace state on the hybrid device. Device reached through
`tools/sshdev`; no job was kicked, booted out or restarted, nothing was written
to an Apple or jailbreak path, and the device was not rebooted.

No serial, UDID, ECID, IMEI, ICCID, phone number, pairing record or hostname is
recorded here. The RootHide bootstrap directory is written as `<jbroot>`.

## Device and scope

| item | value |
| --- | --- |
| device | iPhone XS Max (`iPhone11,6`, `n841ap`, A12/T8020) |
| userland | iPhone OS 27.2.1 (24B156) |
| kernel | Darwin 24.6.0, `xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020` (18.7.12 base) |
| boot | `kern.boottime` = Mon Dec 21 06:10:17 2026, boot args `-v debug=0x2014e launchd_unsecure_cache=1 wdt=-1` |
| snapshot | ~09:48-10:13 (+07) on the current boot, uptime 3 h 59 m at the last read |
| Round 8 baseline | `docs/research/ROUND8_DEVICE_HUNT_DAEMONS.md` |

Commands used (all read-only): `launchctl list`, `launchctl print user/501/<job>`,
`ps`, `uptime`, `mount`, `dmesg`, `ioreg`, `sysctl`, `ls`, `stat`, `test`,
`find`, `su mobile -c ls`, `/var/root/oslog` (live stream), `cat` of crash
reports and log files.

## 1. `launchctl` state

738 jobs: 525 at status 0, 206 at idle jetsam `-9` at the first listing (251 at a
later listing as more daemons idled out), 7 with a real non-zero status.

| job | status | state | runs | note |
| --- | --- | --- | --- | --- |
| `com.apple.LocalAuthenticationUIService` | running (`-11` in the list later) | running, pid 6991 | 7 | segfaults, see finding 1 |
| `com.apple.cameracaptured` | `-6` | running, pid 6125 | 4 | abort, see section 3 |
| `com.apple.chronod` | `-6` | running, pid 279 | 2 | abort in `query_displays()`, see section 3 |
| `com.apple.mediaanalysisd` | `-6` | running, pid 5324 | 2 | abort in Metal, see section 3 |
| `com.apple.gpsd` | `255` | running, pid 26648 | 33 | see finding 3 |
| `us.diatr.shshd` | `78 EX_CONFIG` | spawn scheduled | 1 | see finding 4 |
| `com.apple.webinspectord` | `1` | not running | 1 | unchanged from Round 8 |

Checked jobs, all healthy unless listed above:

| job | state | runs | last exit |
| --- | --- | --- | --- |
| `powerd` | running, pid 51 | 1 | never exited |
| `locationd` | running, pid 79 | 1 | never exited |
| `bluetoothd` | running, pid 103 | 1 | never exited |
| `wifid` | running, pid 56 | 1 | never exited |
| `backboardd` | running, pid 72 | 1 | never exited |
| `runningboardd` | running, pid 35 | 1 | never exited |
| `securityd` | running, pid 130 | 1 | never exited |
| `nsurlsessiond` | running, pid 178 | 1 | never exited |
| `identityservicesd` | running, pid 65 | 1 | never exited |
| `apsd` | running, pid 179 | 1 | never exited |
| `CommCenter` | running, pid 106 | 1 | never exited |
| `powerd`-domain `cfprefsd` | running, pid 126 (`xpc.daemon`) | 1 | never exited |
| `contextstored` | running, pid 69 | 1 | never exited |
| `audiomxd` | running, pid 147 | 1 | never exited |
| `com.apple.mobile.keybagd` | idle `-9` | - | jetsam |
| `nexusd` | not running | 0 | never exited |
| `com.jbboot` | running, pid 44 | 1 | never exited |
| `com.dropbear` | running, pid 87 | 1 | never exited |
| `com.liter8.ddi-services` | running, pid 75 (`ddiwatch`) | 1 | never exited |
| `wiki.qaq.xrashd` | not running (on demand) | 31 | exit 0 |

Two list rows deserve a note rather than a finding:

- `com.apple.SpringBoard` (pid 4190) and `com.apple.lsd` (pid 4189) show `-9` in
  `launchctl list` but `launchctl print` reports `state = running` with no
  `last exit reason` line. The `-9` is a stale last-exit field for jobs
  `jbboot` restarted at boot ("restarted SpringBoard (pid 36) so its tweaks
  load"), not a current failure. Round 8 read the same field as jetsam.
- Every sampled `-9` job (`cryptexd`, `progressd`, `apfs_iosd`,
  `cloudphotod`, `modelcatalogd`, `deleted_helper`) carries
  `last exit reason = JETSAM_REASON_MEMORY_LONGIDLE_EXIT`, confirming the
  Round 8 reading that `-9` here is idle jetsam, not a crash.

`audiomxd` no longer shows `-6`: it is the long-lived pid 147 and its
`CMWakeGesturePhone` assert report is from 2026-12-20.

## 2. `dmesg`, kernel errors, watchdog

`dmesg` holds 110 lines for this boot (the kernel ring is small). Nothing
matches `panic`, `watchdog`, `memorystatus`, `jetsam`, `IOGPUFamily`,
`bogus resource handle`, `os_channel`, `Skywalk`, `SMC`, `AMFI`, `sandbox`,
`pfwatch` or `ddiwatch` as an error. What is there:

- Wi-Fi peer-manager RSSI traffic on `com.apple.p2p.en0`/`awdl0`.
- Lightning/EIS pin measurement on `AppleCBTL1612` (`error:0x0`).
- Audio codec `AppleCS42L75Audio` MCLK/RCO enable/disable (`errorCode: 0x0`).
- `watchdogd[7774]` and `watchdogd[7854]` `apply-protobox` lines: the normal
  watchdog daemon launch, not a watchdog trip.
- One `tcp_connection_summary` for `identityservices` in `SYN_SENT` (addresses
  redacted in this report).

No panic file exists on the device. Boot args still set `wdt=-1`.

## 3. Unified log and crash inventory for this boot

### Access to the log

- `/dev/oslog` and `/dev/oslog_stream` exist. No `log`/`oslog` binary is on the
  device; the installer-provided `/var/root/oslog` is the reader, and it works
  (unlike Round 8, where `/var/mobile/oslog` could not exec). Live streaming
  through it was used for 45 s of this boot.
- The on-disk `Persist`/`Special`/`Signpost` `.tracev3` segments were copied
  read-only to the host. They cannot be decoded here: the logd file format
  (header magic `0x00001000`, version 17, chunkset version 3) is newer than the
  host macOS `log` tool accepts, which refuses the store and traps when forced.
  No chunk markers decode with the older layout either. The segments are
  therefore **not verified** in this round; the live stream and the crash
  reports are the evidence.

### 45 s live stream (09:59-10:01)

6 189 parsed entries. Top emitters: `locationd` (1 756), `cfprefsd` (1 078),
`bluetoothd` (529), `wifid` (410), `kernel_task` (361), `WirelessRadioManagerd`
(260), `searchpartyd` (197), `mDNSResponder` (175), `backupd` (150),
`trustd` (104), `powerexperienced` (84), `audiomxd` (73), `backboardd` (67).

Zero occurrences of `os_channel`, `CMWakeGesture`, `query_displays`,
`AGXMetal`, `GSSCred`, `gpsd`, `sudo` or `atrun` in the window. Recurring
non-fatal noise:

- `usermanagerd`: `Failed to look up persona for pid ...` and
  `Failed to retrieve info for kernel persona ID 4294967295` (12x each).
- `powerexperienced`: `Failed to update CLPC with power target for workload ...`
  and `Write failed for key '<private>' (0x0, 0x84)`.
- `audiomxd`: `MEMixerChannel.cpp:5044 GetParameters unimplemented for param 14`,
  `SetLoudnessFromLM(): is the hardware supported? no`.

### Crash reports on the current boot (21 files, 06:10 onward)

| process | count | kind | top frame |
| --- | --- | --- | --- |
| `Discord` | 5 | SIGABRT | `libellekit hook(_:_:_:)` <- `libphoenix` (known) |
| `LocalAuthenticationUIService` | 5 | SIGSEGV | `l8localauth` / MKB, finding 1 |
| `cameracaptured` | 2 | SIGABRT | C++ terminate in `BWStreamingCVAFilterRenderer` |
| `l8_init_probe`, `l8_ext_probe` | 5 | SIGILL/SIGTRAP/SIGABRT | operator probes against `LocalAuthenticationCredentialServices` |
| `chronod` | 1 | SIGABRT | `QuartzCore query_displays()` <- `+[CADisplay displays]` |
| `mediaanalysisd` | 1 | SIGABRT | C++ terminate (Metal path) |
| `coreauthd` | 1 | SIGABRT | C++ terminate |
| `WidgetRenderer_Default` | 1 | SIGTRAP | `swift::ConcurrentReadableHashMap::resize` (Swift conformance cache) |

### Round 8 signature re-check (whole report corpus, not just this boot)

| Round 8 signature | reports now | newest report | still happening this boot? |
| --- | --- | --- | --- |
| `os_channel_init_ring` trap storm | 215 | 2026-12-19 | no |
| `GSSCred` `os_log_set_client_type` | 43 | 2026-12-20 08:03 | no (idle jetsam `-9`) |
| `CMWakeGesturePhone` assert | 2 | 2026-12-20 08:55 (`audiomxd`; `SpringBoard` 12-19) | no |
| `query_displays()` abort | 73 | 2026-12-21 06:10 (`chronod`) | yes (once) |
| `gpsd` exit 255 | 0 crash reports | - | yes (exit code only, finding 3) |
| `sudo` abort | 1 | 2026-12-20 15:15 | no report on this boot |
| `atrun` status 119 | - | - | still in `jbboot.log` (non-fatal) |

The `os_channel` storm was one bad boot and is not reproducing. The
`GSSCred` trap also has no report on this boot.

### `jbboot.log` (current boot)

`roothide-fixlinks` and `tweaksign` now run with working tools (`dirname` and
`ldid` found; several TweakInject dylibs re-signed ad-hoc), unlike Round 8's
PATH failure. Remaining non-fatal errors: `com.apple.atrun.plist` bootstrap
fails with `119` (service disabled), recorded as non-fatal. `jbboot` restarted
`coreauthd`, `lsd`, `iconservicesagent` and `SpringBoard` once each so tweaks
load; that is the source of the `runs = 2` counts above.

## 4. Telephony, `CommCenter`, CarrierSpace, baseband (static state only)

| item | evidence |
| --- | --- |
| `CommCenter` | running, pid 106, one run, never exited; `/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter` (40 368 496 B, Dec 18 16:31) |
| `CommCenter.orig` | 40 386 384 B, same directory; `cmp -l` reports 342 372 differing bytes, so `CommCenter` is not a copy of `.orig` |
| `CommCenterMobileHelper` | running, pid 6079, `-9` jetsam long-idle on a previous run |
| `CommCenterRootHelper` | not running, 0 runs |
| telephony stack | `CoreTelephony.framework`, `IPTelephony`, `TelephonyCoreUtils`, `AppleBaseband{Link,Manager,Services}`, `SymptomBasebandChannel`, `BasebandTraceHelper` all present under `rootfs` |
| ioreg | baseband nodes present and matched: `baseband` (IOPlatformDevice), `baseband-pcie@0` -> `AppleBasebandPCI`, `AOP_baseband`, `AppleSPUBasebandDriver`, `Baseband Voice` |
| `/dev` | **no** baseband/modem character devices (`bb`, `mav*`, `sbl*` absent); GPS/serial ports exist: `cu.gps`, `tty.gps`, `uart.gps`, `cu.stockholm`, `cu.iap`, `cu.wlan-debug` |
| baseband NVM | `/private/var/wireless/baseband_data/bbfs`: `static.nvm` 755 240 B, `dynamic.nvm` 436 356 B, both updated Dec 21 08:10; `mrc.dat` Dec 16 |
| baseband firmware | `/usr/standalone/firmware`: `Rose/r1p0/ftab.bin`, `SLAM/*.sefw`, `nfrestore/`, `SmartIOFirmwareT7000.bin` |
| carrier bundles | 2 588 entries under `/System/Library/Carrier Bundles/iPhone`; 3 under `/private/var/mobile/Library/Carrier Bundles` |
| CarrierSpace | no `CarrierSpace.framework` in `rootfs/System` (searched to depth 6 and the full `System` tree). `CarrierSpaceManager` and `CarrierBundleCache` strings exist in this boot's log segments, so the code runs from somewhere else (likely a Cryptex or in a dylib cache) |
| CommCenter prefs | `com.apple.commcenter.shared.plist` (99 B, Dec 21 06:10) and `com.apple.commcentermobilehelper.plist` (113 B, Dec 18 11:33) on the Data volume |

No identifier value was read or printed. The baseband is alive at the NVM and
ioreg level, `CommCenter` is stable, and the only structural gaps are the
missing `/dev` modem nodes and the missing on-disk `CarrierSpace.framework`,
which are reported as observations, not defects: I could not show a user-visible
consequence, and cellular services are a known unresolved area for this hybrid.

## 5. Finding: `LocalAuthenticationUIService` segfaults inside `l8localauth`

**Severity: high** (passcode prompt process dies; a hook bug, not a hardware gap).

**Owner:** `device/localauthfix/l8_acm.m:674` (`l8_unmanaged_initWithDataError`).

**Evidence.** Four reports this boot, all `EXC_BAD_ACCESS/SIGSEGV`,
`KERN_INVALID_ADDRESS ... (possible pointer authentication failure)`, same
faulting stack:

| report | first frames |
| --- | --- |
| `LocalAuthenticationUIService-2026-12-21-091637.ips` | `objc_msgSend` <- `l8localauth.dylib:l8_unmanaged_initWithDataError` <- `-[PasscodeViewController passcodeViewPasscodeEntered:]` <- `LACUIPasscodeViewController.passcodeViewModelPasscodeEntered(_:)` |
| `...-091735.ips`, `...-092055.ips`, `...-092918.ips` | identical |

A fifth report (`...-093155.ips`) faults at
`LocalAuthenticationCredentialServices+26980` from
`-[LACPasscodeMKBHelper verifyPasscodeUsingMKB:]`; that one does not involve
`l8localauth`.

**Interpretation.** The app crashed at the `objc_msgSend` inside the hook, on a
PAC-failed pointer. Two candidates:

1. `sel_registerName("initWithPassword:")` is passed as the selector while
   calling `gOriginalUnmanagedInitPassword`. That IMP was swapped in for
   `initWithPassword:` (`l8_acm.m:801`), so the selector is probably right, but
   if the swap was rejected (`l8_swap_any` failed) the IMP is NULL... which is
   checked. If the IMP belongs to a different selector, a wrong selector plus a
   Swift `self` is exactly a PAC fault.
2. `[data isKindOfClass:[NSData class]]` (line 676) itself sends a message to
   `data`; if `data` is a stale or non-object pointer the crash would be there,
   but the symbol offset points deeper into the function, past the prologue.

**Deployment caveat.** The loaded `l8localauth.dylib` (UUID
`8BA02D57-...`) does not match any host artifact: `device/localauthfix/`
`CAF7D2D2-...`, `.liter8/device-runtime/workflow/localauthfix/`
`188A7DB0-...`, `device/payload-roothide/` `1BEEBFBB-...`. The line-level
attribution cannot be proven from the deployed binary; the symbol name is the
only link.

**Discriminating test.** Enter a passcode in an LAUI-hosted prompt with the
marker present and a debugger or stderr attached, and print the resolved IMPs of
`gOriginalUnmanagedInitPassword` and `gOriginalUnmanagedInitData` plus the
class of `data` at entry. Cheapest static check: disassemble
`l8_unmanaged_initWithDataError` (`0xdce4` symbol start in the host artifact)
and confirm which selector is loaded into `x1` before the indirect call.

The runtime marker `<jbroot>/.liter8-localauth` is present (root, mode 0644), so
the hooked branch is active.

## 6. Finding: candidate B from Round 8 is a two-view path artifact, not a vnode issue

**Severity: informational** (it resolves the open question; no defect).

Round 8 saw `access()`/`stat()`/`open()` disagree for
`/System/Library/Frameworks/UIKit.framework` and
`/Applications/MobileSMS.app/Info.plist`. `ROUND8_VAR_MOBILE_VIEW.md` explained
`/private/var/mobile` but not `/System`. Measured here:

| probe | `/System/.../Foundation.framework` | `/Applications/MobileSMS.app/Info.plist` |
| --- | --- | --- |
| dash builtin `test -e/-d/-r` | yes | yes |
| dash glob `*.framework` | 319 matches | - |
| `ls`, `stat`, `cat`, `find` (jbroot binaries) | No such file or directory | No such file or directory |
| `cd` into it, then `ls .` | works (`Info.plist`, `PlugIns`, ...) | works |
| `su mobile -c ls` | No such file or directory | - |
| `zsh` `[[ -d ]]` | no | - |

Explanation: `/bin/sh` is the stock system `dash` and loads no RootHide
libraries (`DYLD_PRINT_LIBRARIES` shows `/bin/sh`, `libiconv`, `libcharset`,
`libSystem`), so its `stat` sees the **real** root. `ls`, `cat`, `stat` and
`find` are jbroot binaries that load `libiosexec` + `libroothide` +
`roothideinit`, so they see the **jbroot overlay**. The jbroot has real
directories `<jbroot>/System/Library/Frameworks` and
`<jbroot>/Applications` that shadow the system ones and are empty or nearly
empty (`Frameworks`: 0 entries vs 319; `Applications`: 9 entries vs 267).
`opendir` on the shadow returns nothing, while `openat` on a full component
path still reaches the real tree, which is why `cd` + `ls .` works.

So `/System/Library/Frameworks/UIKit.framework` is **not** DSC-only and **not**
a vnode cache problem: it is a real directory that one view hides. Tool
selection decides the answer, not path state. This is the same class as the
`/private/var/mobile` finding and should be treated as an SSH-shell debugging
caveat: use `test`/dash for real-root existence, `/rootfs/...` for real-root
contents, and jbroot binaries only for jbroot paths.

## 7. Ranked findings

| # | severity | finding | owner |
| --- | --- | --- | --- |
| 1 | high | `l8localauth` hook segfaults `LocalAuthenticationUIService` at `l8_unmanaged_initWithDataError` (4 reports this boot) | `device/localauthfix/l8_acm.m:674` |
| 2 | info | Round 8 candidate B resolved: empty jbroot shadow dirs + RootHide-interposed binaries, not a vnode race; dash sees the real root | none |
| 3 | low | `gpsd` exits 255 while `KeepAlive SuccessfulExit=false`, 33 runs this boot, no crash report; `/dev/{cu,tty,uart}.gps` exist | gpsd / hybrid27 |
| 4 | low | `us.diatr.shshd` is stuck in `EX_CONFIG` 78: plist `Program` is jbroot-only `<jbroot>/bin/sh`, `ProgramArguments[0]` is `/usr/bin/sh` (absent at the real root), and the wrapper `#!/bin/sh` then `exec /usr/sbin/shshd` (also jbroot-only) | bootstrap plist/wrapper |
| 5 | low | `cameracaptured` (`-6`, 2 reports), `mediaanalysisd` (`-6`), `chronod` (`-6`, `query_displays()`), `coreauthd` (abort), `WidgetRenderer_Default` (Swift hashmap trap) still crash this boot | graphics/vision shims, `hybrid27fix` |
| 6 | info | Round 8 `os_channel` (215) and `GSSCred` (43) storms are not reproducing; newest 2026-12-19 and 2026-12-20 | hybrid kernel/userland |

## Checked and clean

- `dmesg` and the kernel ring: no panic, watchdog trip, jetsam or `os_channel`
  error; no panic file on disk.
- All 26 named daemons are running with one run and no exit, except the ones
  listed above.
- `com.jbboot`, `com.dropbear`, `com.liter8.ddi-services` (`ddiwatch`, 23
  `started` lines in `ddiwatch.log`), `xrashd` (exit 0) are healthy.
- The one `/private/var` mount is `nodev` but not `nosuid` (suid tools work);
  `jbboot` remounted it with `suid,nodev,noatime`.
- No crash report exists for `ddiwatch`, `pfwatch`, `dropbear`, `jbboot`,
  `irisind`, `gpsd` or `xrashd`.
- Baseband NVM, ioreg baseband nodes and the telephony frameworks are present;
  `CommCenter` is stable.

## Not verified

- **On-disk unified log**: the `.tracev3` segments of this boot were not
  decoded (host `log` rejects version 17 chunksets). Only a 45 s live window and
  the crash reports are evidence. A device-side or updated-format decoder is
  needed to search the whole boot.
- **`l8localauth` line-level cause**: the deployed dylib UUID matches no host
  artifact, so the exact faulting call is inferred from the symbol name.
- **`chronod`/`cameracaptured`/`mediaanalysisd` root causes**: unchanged from
  Round 8; no assert strings were captured.
- **Telephony behaviour**: no call, SMS, or data test was run (not read-only),
  and no identifier was read. Whether the missing `/dev` modem nodes or the
  absent `CarrierSpace.framework` has a user-visible effect is unknown.

ISSUES
