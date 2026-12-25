# Round 10: live hardware verification of the Round 9 fixes

- **Date:** 2026-12-21 (device clock; checks ran 21:31-21:52)
- **Agent:** research sub-agent, strictly read-only on device (no writes, no restarts, no reboots). The only repo change is this report.
- **Repository:** Liter8, `main`, head `630ba94`
- **Target:** iPhone XS Max (`iPhone11,6`, `D331p`, A12 `T8020`), hybrid iOS 27 userland `24B156` on the `22H390` kernel, `Darwin 24.6.0`, `PATCHED_ARM64_T8020`, RootHide `.jbroot-<REDACTED>`, `lhook` enabled for this boot.
- **Inputs:** `AGENTS.md`, `docs/research/ROUND9_R7_BATTERYPACK_FREEZE.md`, `ROUND9_REGRESSION_CHECK.md`, `ROUND9_R8_FINDINGS.md`, `tools/sshdev`, `tools/logdev`.
- **Live baseline given in the brief:** `Kernelcache.im4p` SHA-256 `c24271b8...6341578` (2,105 records, `boot-hybrid-sep`), `/rootfs/usr/lib/l8usermanager.dylib` `09d1138d...c9670d67`, `$JB/usr/lib/TweakInject/l8localauth.dylib` `3ef78ae7...1149fae`.

Evidence classes used below: **[HW]** measured on the device this session, **[LOG]** device log/report text, **[STATIC]** source reading on the host, **[INFER]** reasoned from evidence, **[UNVER]** could not be checked.

Redaction: serials, ECID, UDID, hostname, `jbroot` suffix, crash-reporter key and vendor UUIDs are omitted.

---

## 1. Verdict

`ISSUES` (no crash caused by an l8 frame this boot; one functional gap in the bank feature)

| # | Area | Verdict |
| --- | --- | --- |
| 1 | Boot identity, uptime, `ioreg` battery objects | PASS for boot and Pack; **ISSUES** for Bank (`AppleSmartBatteryBank` has no `BatteryData`) |
| 2 | `powerd` / `dasd` battery and SMC logs | ISSUES (repeating `bank[0] has no BatteryData property`); no SMC or battery error |
| 3 | `usermanagerd`, keybags | PASS for the process and reader guard; keybag modes still `0644` (Round 9 recommendation not applied by the writer) |
| 4 | `coreauthd` / `LocalAuthenticationUIService`, `lhookctl`, crash reports | PASS for no new crash in either process; the Round 9 SIGSEGV did not recur and was also not exercised |
| 5 | `ResetCounter`, `jbboot.log`, deployed hashes, stale dylibs | PASS (no `dirname` failure this boot, both hashes match, two stale dylibs remain) |

---

## 2. Boot identity and battery objects [HW]

```text
kern.boottime: { sec = 1797863027, usec = 465881 } Mon Dec 21 21:23:47 2026
kern.bootsessionuuid: 92414F83-75E5-4F80-97C4-43D8CACDF528
kern.version: Darwin Kernel Version 24.6.0: Tue Jul 21 20:50:11 PDT 2026; root:xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020
uptime at check: 0:09 (21:32), load average 2.21 17.50 17.42
```

The boot completed: the kernel is up, `SpringBoard`, `backboardd` and every named daemon are running, and `lhook` is loaded. The Round 7 boot freeze (`SMC started#####`) did **not** reproduce.

`ioreg` class view shows the metaclass insertions are live, as separate nodes is *not* the shape: the insert is above the existing objects, so `ioreg -c` matches the object by conformance.

| Object | Conforms to | Key properties measured |
| --- | --- | --- |
| `AppleSmartBattery` (id `0x100000492`) | `AppleSmartBatteryPack` | `"ID" = 0`, `"BankCount" = 1`, `"VirtualTemperature" = 3529`, `"Temperature" = 3529`, `"BatteryData" = {... "VirtualTemperature"=3529 ...}` |
| `AppleBatteryAuth` (id `0x10000051c`) | `AppleSmartBatteryBank` | `"PackIndex" = 0` only |

`AppleSmartBatteryPack` and `AppleSmartBatteryBank` have no independent instances (an `ioreg -c` node listing shows only `AppleBatteryAuth` under `AppleSmartBattery`); that is expected for a metaclass inserted above a stock class, and `getClassName()` stays `AppleSmartBattery` / `AppleBatteryAuth` by design (`KernelHybridBatteryPackResolver.swift:50-56` [STATIC]).

**Finding 1 (minor, functional).** `"BatteryData"`, `"PackID"` and `"BankID"` are absent from `AppleBatteryAuth` [HW]. At this head the source says this is deliberate (`KernelHybridBatteryPackResolver.swift:42-47`: the child mirror is *not* done because it froze boot under `[x20, #0x210]`; `:64-72`: `PackID`/`BankID`/initial `BatteryData` were removed for the same reason). The consequence is visible: any `24B156` consumer that matches `AppleSmartBatteryPack`/`AppleSmartBatteryBank` and reads `BatteryData` from the bank object gets nothing (section 3).

**Finding 2 (documentation, low).** The same resolver still emits record summaries and evidence strings that claim the removed work: `"Publish PackIndex=0, PackID=0, BankID=0, and initial BatteryData on AppleBatteryAuth..."` at `KernelHybridBatteryPackResolver.swift:271` (with `"Copies BatteryData from retained parent via getParentIterator..."` at `:280`) and `"Mirror ... onto AppleSmartBatteryBank children"` at `:288-289` [STATIC]. A reader of `liter8 resolve --records-out` would conclude the bank carries `BatteryData` when it does not. This is an evidence-string mismatch, not a patch defect.

---

## 3. `powerd` and `dasd` [LOG]

Live unified log streamed with `tools/logdev --info --noLevelInfo` (~38.6k lines over 40 s, saved and filtered host-side; oslog supports only `--info/--debug/--noLevelInfo`, so there is no process filter on the device).

| Process | Line | Assessment |
| --- | --- | --- |
| `powerd[51]` | `_readPackAndBankBatteryData: bank[0] has no BatteryData property` at 21:49:45 and 21:50:05 | repeats every battery poll (about 20 s); direct consequence of Finding 1 |
| `kernel_task[0]` | `SmartBattery: finished polling type 4` at 21:49:45, 21:50:05 | poll completes normally, no timeout or error |
| `dasd[88]` | `Trigger: /device/system/battery/dataDictionary is now [...]`, `Attempting to suspend based on triggers: com.apple.duetactivityscheduler.pluggedinpolicy.batteryStatus`, `Ignoring trigger ..., conditions are worse (policy: Charger Plugged In Policy)`, `Activity <private> has preventDeviceSleep 0. Externally Powered: 1` | normal DAS battery bookkeeping; no error |
| `powerd[51]` | `Sleep revert state: 1`, many `SystemIsActive ... app<com.apple.Music>` create/release pairs | unrelated to the battery patch |

Counts over the 40 s window: `VirtualTemperature` 0, `BatteryPack` 0, `bank[0]` 1, SMC error/warning 0. No battery error, no `SMC` timeout, no `AppleBatteryAuth` fault line appeared.

---

## 4. `usermanagerd` and keybags

### 4a. Process and logs [HW]/[LOG]

- `usermanagerd` pid 113, up since boot (`ps -A -o pid,etime,comm`) [HW].
- `launchctl list com.apple.mobile.usermanagerd` returns "Could not find service ... in domain for ports"; `keybagd` (pid 58) is listed and running, and `usermanagerd` appears in `launchctl list` as pid 113 [HW]. The missing label lookup is the same shape as other services on this install and is not a stopped process.
- Log lines (49 total, all one message family x12): `Failed to retrieve persona info for pid 22242: [3: No such process]`, `kpersona_info(4294967295) failed`, `Failed to look up user UID for current persona 4294967295`. The pid (`backupd`) exited while its persona was being looked up, and the persona id is `-1` (`4294967295`). This is a transient lookup race for another process, not an `usermanagerd` failure; no l8 function name appears.

### 4b. Keybag directory [HW]

```text
drwx------ root wheel        /private/var/keybags          (mtime Dec 21 21:23)
-rw-r--r-- root wheel  1332   liter8_slot0.kb   Dec 17 01:29
-rw-r--r-- root wheel  1332   liter8_system.kb  Dec 17 01:15
-rw------- root wheel  1037   persona.kb        Dec 18 12:40
-rw-r--r-- root wheel  1058   usersession.kb    Dec 21 21:23   <- rewritten this boot
```

- Modes: `liter8_slot0.kb`, `liter8_system.kb` and `usersession.kb` are `0644`; `persona.kb` is `0600`. The directory is `0700 root:wheel`.
- Last writer of `usersession.kb`: something outside this repo, at 21:23 (boot time). The repo only reads it (`device/usermanagerfix/l8usermanager.m:535-600` [STATIC]).
- Round 9 (`ROUND9_R8_FINDINGS.md` §2) recommended mode `0600` for the writer and a reader guard. The reader guard **is** in the tree: `l8usermanager.m:351` opens with `O_RDONLY|O_NOFOLLOW`, `:357` `fstat`, `:363-370` requires `S_ISREG`, a non-negative size and `(st_mode & (S_IWGRP|S_IWOTH)) == 0` [STATIC]. So `0644` passes the guard (it is not group/world *writable*), and `0666` would be refused. The mode itself is still `0644`; the writer's `chmod` is outside the repo and was not applied.

---

## 5. `coreauthd`, `LocalAuthenticationUIService`, `lhookctl`, crash reports

### 5a. Process state [HW]

| Process | State |
| --- | --- |
| `coreauthd` pid 4049 | running 13:00 at check; `launchctl procinfo 4049` → `DYLD_INSERT_LIBRARIES => /usr/lib/lhook:/usr/lib/l8hybrid27.dylib` |
| `LocalAuthenticationUIService` pid 4155 | running 11:48 at check; `launchctl procinfo 4155` → `(pid 4155 is not managed by launchd)` |
| `SpringBoard` pid 4039 | running 13:02 |
| `keybagd` pid 58 | running |

[l8localauth is loaded]: `procinfo` for `coreauthd` lists only `lhook` and `l8hybrid27` in `DYLD_INSERT_LIBRARIES`. That variable does not prove whether `l8localauth` is later loaded through ElleKit/TweakInject, and no `vmmap` or `dyld` image listing is available on this device [UNVER]. The `l8localauth` injection marker exists as `/private/var/containers/Bundle/Application/.jbroot-<REDACTED>/.liter8-localauth` (`-rw-r--r-- root wheel`, i.e. 0644, accepted by the marker rule "not writable by group or others") [HW].

### 5b. `lhookctl status` [HW]

```text
enabled for this boot (roothide: /private/var/containers/Bundle/Application/.jbroot-<REDACTED>)
appgroup: /private/var/mobile/Containers/Shared/AppGroup/.jbroot-<REDACTED>
blacklist: mode=blacklist file_entries=0 plist=present plist_blocked=2 plist_allowed=0
```

`plist_blocked=2` (Round 9 measured 1). `lhookctl blacklist list` now returns two entries: `com.hammerandchisel.discord` and `com.lemon.lvoverseas`. The count follows the configured blacklist and is not a regression.

### 5c. All `.ips` reports since `2026-12-21 21:23:45` [LOG]

Five reports, all within four minutes of boot. None names an `l8*.dylib` frame.

| Report | Time | Signature | Assessment |
| --- | --- | --- | --- |
| `ResetCounter-...-212359.ips` | 21:23:59 | `bug_type 115`, `Reset count: 0`, `Boot failure count: 1`, `Boot faults: wdog,reset_in1`, `Boot stage: 0x0` | routine: the previous boot's report (`061032`) has the same `Boot failure count: 1` and `wdog,reset_in1` fault (plus button reset), and reset count is 0 (no panic loop) |
| `chronod-...-212416.ips` | 21:24:16 | SIGABRT, `abort()` in `query_displays()` <- `ensure_displays()` <- `+[CADisplay displays]` <- `+[UIScreen initialize]` | the known cold-boot race from `ROUND9_R8_FINDINGS.md` §4b; `chronod` runs now (`launchctl list` `-6` then restarted). `l8hybrid27.dylib` is loaded, no l8 frame |
| `SpringBoard-...-212428.ips` + `.000.ips` | 21:24:28 | SIGABRT, `__assert_rtn` on thread `com.apple.CoreMotion.CMWakeGesturePhonePrivateQueue`, frames `__pthread_kill/pthread_kill/abort/__assert_rtn` then `CoreMotion` | no l8 frame; `l8hybrid27.dylib` loaded; the process was the 21:23:56 restart from `l8boot`. Not attributed to l8 by the report; cause not established [INFER: CoreMotion assertion during boot, likely the same cold-boot family as the display race] |
| `Runner-...-212734.ips` | 21:27:34 | SIGSEGV `KERN_INVALID_ADDRESS 0x1`, `objc_release_x8` <- `-[UINibDecoder dealloc]` <- `-[UIStoryboard dealloc]` | third-party app (`bundleID notes.3u`, Flutter/React images), no l8 image loaded |

- **No `LocalAuthenticationUIService` report** was produced this boot. The Round 9 crash (`SIGSEGV` inside `l8_unmanaged_initWithDataError`, `l8_acm.m:674-692`) did **not** recur, but a passcode was also not entered this session, so this is absence of the trigger, not proof of a fix [UNVER].
- Earlier reports between 09:33 and 21:00 (e.g. `Sileo` 17:25, `SiriSearchFeedback` 19:40) exist but predate this boot and are outside the window.

---

## 6. `ResetCounter`, `jbboot.log`, deployed artifacts

### 6a. `ResetCounter` [HW]/[LOG]

`nvram -p` does not expose `ResetCounter` on this build; the value is in the `.ips` above (`Reset count: 0`). There is no `Panics/` directory under CrashReporter, and the `systemgroup.com.apple.osanalytics/DiagnosticReports` listing has no panic report newer than `Runner` 21:27.

### 6b. `jbboot.log` for this boot [HW]

The current boot block (the last one in `/rootfs/var/mobile/jbboot.log`) contains no `dirname: command not found` and no `command not found`:

```text
l8boot: remount /private/var (-o suid,nodev,noatime) old_flags=0x14809018 exit=0 new_flags=0x14809010
l8boot: ran roothide-fixlinks
l8boot: ran tweaksign
l8boot: launchctl bootstrap com.apple.atrun.plist exited with status 119 (non-fatal)
l8boot: injection enabled for this boot
l8boot: restarted coreauthd (pid 138) so its tweaks load
l8boot: restarted lsd (pid 135) so its tweaks load
l8boot: restarted iconservicesagent (pid 330) so its tweaks load
l8boot: restarted SpringBoard (pid 439) so its tweaks load
```

The two `dirname` lines are at lines 1051/1053 of the file, in an **older** block (before this boot), identical to the Round 9 record. The `com.apple.atrun.plist` status 119 is pre-existing and marked non-fatal.

### 6c. Deployed hashes [HW]

| Path | Measured SHA-256 | Baseline | Match |
| --- | --- | --- | --- |
| `/rootfs/usr/lib/l8usermanager.dylib` | `09d1138d16dc213a36d45ea39ff5c80e66e26bfbf9d8a11653e5d315c9670d67` | same | yes |
| `$JB/usr/lib/TweakInject/l8localauth.dylib` (mtime Dec 21 21:12) | `3ef78ae7963cbaeb7aac4abc0da00da9704996ea1434e963b73aefe6c1149fae` | same | yes |

Stale copies still present in `$JB/usr/lib/TweakInject/`:

| Path | SHA-256 | mtime | Note |
| --- | --- | --- | --- |
| `l8usermanager.dylib` | `ca6f589b9a228ccda55fe20ddba63ec6ae8ad740ac8dd2c4cfa04e0ab9767ef7` | Dec 18 12:47 | older than the `/rootfs/usr/lib` copy; Round 9 already recorded this |
| `l8cfprefshook.dylib` | `1467746d8f1a1874cfb5d577c6f33edaa2a4bf945e978f0d3ed060165f1fca09` | Dec 18 16:32 | no matching local artifact this session |

Both are loaded only for their plist-scoped processes (`usermanagerd`; `cfprefsd`), so the stale `TI/l8usermanager.dylib` could shadow the current one if `TweakInject` wins over the weak load path. Which copy is actually mapped could not be observed [UNVER].

---

## 7. Round 9 fix verification

| Round 9 item | Source | Status | Evidence |
| --- | --- | --- | --- |
| `AppleSmartBatteryPack` boot freeze | `ROUND9_R7_BATTERYPACK_FREEZE.md` | **PASS** | device boots and stays up; no freeze after `SMC` [HW] |
| Child-iterator mirror removed from the locked path | same | **PASS** | no iterator-owned child in `BatteryData` path; bank has no `BatteryData` at all [HW] |
| Cave-collision guard (`isUnclaimedCave`, exact word count) | same §2.5 / Fix C | not re-checked this round | static only [UNVER] |
| `dirname` PATH failure on boot | `ROUND9_REGRESSION_CHECK.md` §1 | **PASS** for this boot | no `dirname` line in the current `jbboot.log` block [HW] |
| Deployed `l8localauth` behind source | same §2 | unchanged in kind | now `3ef78ae7...`; no local build to compare against [UNVER] |
| `LocalAuthenticationUIService` SIGSEGV in `l8_unmanaged_initWithDataError` | same §6a / `ROUND9_R8_FINDINGS.md` §1 | **not reproduced, not verified** | no LAUIS `.ips` this boot; passcode path not exercised [UNVER] |
| Keybags world-readable (`0644`) | `ROUND9_R8_FINDINGS.md` §2 | **PARTIAL** | `liter8_slot0.kb`, `liter8_system.kb`, `usersession.kb` still `0644`; reader guard present in source [HW]/[STATIC] |
| `oslog` cannot execute / path views | same §3 | **PASS** | `tools/logdev` streamed the live log this session [HW] |
| `query_displays()` abort | same §4b | **recurred once**, self-recovered | `chronod-212416.ips`; `chronod` running now [LOG] |
| `cameracaptured` abort | same §4a | not re-checked | no new report this boot [UNVER] |
| `l8acmuc` unreachable | same §1 | not re-checked | out of scope this round [UNVER] |

---

## 8. What could not be verified

- Whether `l8localauth.dylib` is actually loaded into `LocalAuthenticationUIService`/`coreauthd` (no `vmmap`, `dyld` image listing or `procinfo` dylib list available for those processes).
- Whether the Round 9 passcode crash is fixed (no passcode entry this session), and whether the `initWithPassword:` selector/`pwOrig` guard in `l8_acm.m:674-692` was changed since Round 9.
- Which `l8usermanager.dylib` copy (`/rootfs/usr/lib` vs `TweakInject`) is mapped in pid 113.
- The exact reader of `usersession.kb`'s `0644` mode (writer is outside the repo).
- The cause of the `SpringBoard` CoreMotion assertion (no l8 frame, no `asi` string in the report).
- Kernel static claims: this session did not disassemble `Kernelcache.im4p`, so the cave/shape claims for `630ba94` are taken from source, not re-derived.

A note on evidence quality: during this session the device's own `/bin/grep` and `/usr/bin/grep` intermittently returned `No such file or directory`, and `ls /usr/lib/TweakInject` failed while `sha256sum` of a file in the same directory succeeded. This is the RootHide path-view split already described in `ROUND9_R8_FINDINGS.md` §3, and every check above was re-run through a path view that worked before it was recorded.

---

## 9. Commands

| Command | Result |
| --- | --- |
| `tools/sshdev 'sysctl kern.boottime kern.bootsessionuuid kern.version; uptime'` | boot 21:23:47, up 0:09 |
| `tools/sshdev 'ioreg -w0 -p IOService'` | 1509-line tree; `AppleSmartBattery` + `AppleBatteryAuth` |
| `tools/sshdev 'ioreg -c AppleSmartBatteryBank / -c AppleSmartBatteryPack -r -l -w0'` | `PackIndex = 0`; `ID = 0`, `BankCount = 1`, `VirtualTemperature`, `BatteryData` |
| `tools/sshdev 'ioreg -w0 -r -n AppleSmartBattery -l'`, `-n AppleBatteryAuth` | property sets in section 2 |
| `tools/logdev --info --noLevelInfo` (40 s) | 38,665 lines; filtered host-side |
| `tools/sshdev 'ps -A -o pid,etime,comm; launchctl list'` | process tables |
| `tools/sshdev 'launchctl procinfo 113 / 4049 / 4155'` | section 5a |
| `tools/sshdev 'lhookctl status; lhookctl blacklist list; lhookctl blacklist mode'` | section 5b |
| `tools/sshdev '/bin/ls -la /private/var/keybags/'` | section 4b |
| `tools/sshdev 'sha256sum ...'` | section 6c |
| `tools/sshdev 'cat /rootfs/var/mobile/jbboot.log'` | 1130 lines, section 6b |
| `tools/sshdev 'cat .../CrashReporter/<ips>'` | sections 5c, 6a |

No device-mutating command was run: no write, no daemon restart, no reboot, no restore, no boot.
