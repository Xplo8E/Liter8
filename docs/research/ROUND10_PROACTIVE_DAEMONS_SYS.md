# Round 10: proactive daemon, launchd, syslog and system-service hunt

Read-only audit of `launchctl`, daemon jobs, the live unified log and `dmesg`
on the freshly booted hybrid device. Nothing was written to an Apple or
jailbreak path, no job was kicked, restarted or booted out, and the device was
not rebooted. The only repo change is this report.

No serial, UDID, ECID, IMEI, ICCID, phone number, pairing record or hostname is
recorded here. The RootHide bootstrap directory is written as `<jbroot>`, the
AppGroup container as `<appgroup>`.

Evidence classes: **[HW]** measured on the device this session, **[LOG]** device
log or crash-report text, **[STATIC]** host-side source/binary reading,
**[INFER]** reasoned from evidence, **[UNVER]** could not be checked.

## Device and scope

| item | value |
| --- | --- |
| device | iPhone XS Max (`iPhone11,6`, `d331pap`, A12/T8020) |
| userland | iPhone OS 27.2.1 (24B156) |
| kernel | Darwin 24.6.0, `xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020` (18.7.12 base) |
| boot | `kern.boottime` Mon Dec 21 21:23:47 2026, bootSession `92414F83-...` [HW] |
| repo | Liter8 `main`, head `630ba94` |
| snapshot | 21:31-23:26 (+07), uptime 7 m to 2 h 03 m |
| prior research | `ROUND9_HUNT_DAEMONS.md`, `ROUND9_XRASH_AND_CRASHES.md`, `ROUND10_R9_BOOT_VERIFY.md`, `AGENTS.md` |

Commands (all read-only): `launchctl list`, `launchctl print <domain>/<job>`,
`ps`, `dmesg`, `ioreg`, `dpkg -V/-S/-L/-s`, `ls`, `stat`, `test`, `readlink`,
`otool`, `codesign` (host side), `tar` copies to `/tmp` for host parsing,
`/var/root/oslog` streamed through `tools/logdev` (30 s notice window, 40 s info
window, 30 s debug window, plus a 90 s `-p gpsd` debug window).

## Verdict

`ISSUES` - one new high-severity bootstrap defect (missing `dash`, plus a broken
`/usr/bin/sh` link) and one new medium SpringBoard cold-boot abort. The six
named daemons are explained below; three are still open.

| # | finding | severity | new? |
| --- | --- | --- | --- |
| F1 | `dash` package files missing (`/usr/bin/dash`), `/usr/bin/sh` dangling, `/bin/sh` works only by resolver luck | high | **new** |
| F2 | `SpringBoard` aborts in `CoreMotion` `CMWakeGesturePhone` assert queue at boot | medium | **new this boot** (signature known) |
| F3 | `us.diatr.shshd` `EX_CONFIG` 78 - wrapper is unreachable from the job's `Program` | low | still open (R9 #4) |
| F4 | `gpsd` exits 255 after every GNSS session, 33 runs in 2 h | low | still open (R9 #3) |
| F5 | `chronod` `query_displays()` abort at 86 s uptime | low | still open (R9 #5) |
| F6 | `webinspectord` exit 1 - cryptex path not in this boot's namespace | low | still open (R8/R9) |
| F7 | Xrash: watched dirs are jbroot shadows; real reports are elsewhere | low | refined (R9 #1) |
| F8 | `AppGroup/var` shadows `mobile/Library`, so CLI tools miss CrashReporter | low | refined (R8) |
| F9 | `mediaanalysisd` Metal abort | not reproduced | R9 (no report this boot) |
| F10 | `Music` abort, `-[__NSDictionaryM length]` | medium (app) | **new** |

## 1. `launchctl` audit [HW]

718 jobs in `user/501` (`launchctl list`): 706 at status 0, 7 at idle-jetsam
`-9`, 5 with a real non-zero status.

| job | status | state | runs | note |
| --- | --- | --- | --- | --- |
| `com.apple.gpsd` | `255` | running, pid churn | **33** | F4 |
| `com.apple.shshd` (`us.diatr.shshd`) | `78 EX_CONFIG` | spawn scheduled | 1 | F3 |
| `com.apple.chronod` | `-6` | running, pid 269 | 2 | F5, one abort at boot |
| `com.apple.webinspectord` | `1` | not running | 1 | F6 |
| `com.apple.SpringBoard` | `-9` (list) | running | 4 | stale field; real abort at boot is F2 |
| `com.apple.lsd` | `-9` (list) | running | - | stale field, restarted by `jbboot` |
| `wiki.qaq.xrashd` | `0` | not running | 6 | on-demand watcher, exit 0 |

The seven `-9` rows (`SpringBoard`, `lsd`, `iconservicesagent`, `PosterBoard`,
`InputUI`, `AccessibilityUIServer`, `CoreAuthentication.daemon`) carry
`JETSAM_REASON_MEMORY_LONGIDLE_EXIT` or `OS_REASON_SPRINGBOARD` reasons and are
running now; the same reading as Round 9, not crashes.

Highest run counts (`launchctl print`, 718 jobs):

| job | runs | last exit |
| --- | --- | --- |
| `com.apple.backupd` | 58 | 0 (on-demand, exits cleanly) |
| `com.apple.gpsd` | 33 | 255 |
| `com.apple.biomesyncd` | 9 | 0 |
| `wiki.qaq.xrashd` | 6 | 0 |
| `com.apple.CoreRoutine.helperservice` | 6 | 0 |

Named daemons checked, all running with one run and no exit: `powerd`,
`locationd`, `wifid`, `bluetoothd`, `apsd`, `identityservicesd`, `securityd`,
`nsurlsessiond`, `CommCenter`, `runningboardd`, `dasd`, `backboardd`,
`contextstored`, `audiomxd`. `com.apple.jbboot`, `com.dropbear` and
`com.liter8.ddi-services` are running.

## 2. F1 (new, high): the `dash` package is half missing

**Symptom.** `dpkg -V dash` reports three missing files [HW]:

```text
missing     /usr/bin/dash
missing     /bin/sh -> /usr/bin/dash
missing     /usr/bin/sh -> /usr/bin/dash
```

`/usr/bin/dash` does not exist in the jbroot, on the real root, in
`<appgroup>`, or in the stock rootfs binaries (bounded search over
`/usr/bin /bin /usr/local/bin /usr/libexec` of both views) [HW]. `dash` is
`Essential: yes`, `Priority: required`, and `bash` plus the bootstrap meta
package depend on it [HW].

**Why the device still has a shell.** `/bin/sh` is a symlink to
`.jbroot/usr/bin/dash`, executed from `/bin/`. RootHide resolves `.jbroot` one
level up from `/bin`, i.e. to the jbroot, so `/bin/sh` runs the stock
`/rootfs/bin/sh` (UUID `95DA63F7-DEFA-3394-A33F-374D41F1190C`, confirmed equal
to `/rootfs/bin/sh` on the host) [HW]/[STATIC]. `/usr/bin/sh` has the same
target but only `/usr/bin/.jbroot` exists as a link while the resolved
`<jbroot>/usr/bin/dash` does not, so it fails with ENOENT:

```text
/bin/sh     -> ok
/usr/bin/sh -> sh: /usr/bin/sh: No such file or directory
/bin/bash   -> No such file or directory
/bin/dash   -> No such file or directory
```

**Consequence.** Anything that execs `/usr/bin/sh`, `/bin/bash` or `/bin/dash`
by name gets ENOENT, while `/bin/sh` silently resolves to the *stock iOS* shell
instead of the bootstrap `dash` the packages expect. That is a latent
POSIX-option/behaviour split between shell paths, and it breaks `bash`
entirely. `us.diatr.shshd` (F3) and every `#!/usr/bin/sh`-style script are in
this class.

**Root cause.** Not proven. Candidates [INFER]:
1. `roothide-fixlinks` / `tweaksign` or a `dpkg` post-invoke moved or replaced
   `/usr/bin/dash` (its sibling files `/usr/share/doc/dash` and
   `/usr/share/man/man1/dash.1.zst` are intact [HW]).
2. The package was installed while the file was diverted, and nothing
   reinstalled it.
3. Something deleted it by name (`usr/bin/dash` appears in no Liter8
   `varClean` list [STATIC]).

**Proper fix (design, not applied):**
1. A bootstrap integrity pass in `device/finalize.sh` next to the existing
   `ek_package_complaints`: run `dpkg -V` over `dash bash coreutils` and treat
   `missing` on `Essential` packages as a hard failure, then `apt-get install
   --reinstall dash` (offline package cache) instead of hand-creating the file.
2. In `device/roothide_fixlinks.py`, treat a `.jbroot`-relative link whose
   resolved target is absent as a defect for runtime roots even when the link
   itself resolves one level up (today `/bin/sh` is reported healthy while its
   documented target is gone).
3. Add a provision-time self-test: `/usr/bin/sh -c true` and `/bin/sh -c true`
   must both succeed and `readlink -f` of both must be the same file.

## 3. F2 (new this boot, medium): `SpringBoard` aborts in CoreMotion at boot

`SpringBoard-2026-12-21-212428.ips` (+ `.000.ips`): `EXC_CRASH/SIGABRT`,
`uptime 96`, faulting thread on queue
`com.apple.CoreMotion.CMWakeGesturePhonePrivateQueue` [LOG]:

```text
__pthread_kill -> pthread_kill -> abort -> __assert_rtn
  -> CoreMotion +0xc1b9c -> CoreMotion +0x3a210 -> _dispatch_call_block_and_release
```

Loaded images include `l8hybrid27.dylib` but no Liter8 frame is in the stack
[LOG]. The same `CMWakeGesturePhone.mm:591` assert (`cmp w2, #0xc; b.hs`) was
analyzed in `2026-12-19-hybrid27-round3-latent-bugs.md`; the offending `w2`
source was never captured. `audiomxd` hit the same assert on 2026-12-20 [LOG].
`SpringBoard` is up now (runs 4) [HW].

**Discriminating test.** With a debugger attached to `SpringBoard`, break on
`__assert_rtn` and read `w2` plus the caller frame `[sp, #0x18]` when
raise-to-wake/tap-to-wake is toggled. **Fix** depends on that value: if it is a
stale AOP/motion property from the 22H390 kernel, the fix belongs in the
hybrid27 shim that answers `toPropertyC:`; nothing should be patched in
CoreMotion itself.

## 4. F3 (low, still open): `us.diatr.shshd` exits `EX_CONFIG` 78

Job facts [HW]: domain `user/501`, `Program =
<jbroot>/bin/sh`, `ProgramArguments = [/usr/bin/sh,
/usr/libexec/shshd-wrapper]`, `runs = 1`, `last exit code = 78: EX_CONFIG`,
event-monitor trigger on `com.apple.launchd.helper`.

Chain:
1. launchd execs `<jbroot>/bin/sh` (a link to `.jbroot/usr/bin/dash`). It
   resolves to the jbroot, where `/usr/bin/dash` is missing (F1), so only the
   resolver's one-level-up fallback keeps it working.
2. That shell runs the script `/usr/libexec/shshd-wrapper`, a 33-byte
   `#!/bin/sh` script ending in `exec /usr/sbin/shshd $@` [HW].
3. From a shell started via `<jbroot>/bin/sh`, `/usr/libexec/shshd-wrapper`
   is not reachable: `/usr/libexec/shshd-wrapper: No such file or directory`
   (exit 127) [HW]. launchd reports the same failure as 78.
4. Even if reached, `/usr/sbin/shshd` is only in the jbroot's `/usr/sbin`
   (setuid `-rwsr-xr-x 0:0`, `platform-application` + `task_for_pid-allow`
   + `get-task-allow` entitlements) [HW]/[STATIC].

The wrapper's own `#!/bin/sh` is also the stock shell, which would then resolve
`/usr/sbin/shshd` against the real root and miss it - a third layer.

**Proper fix (design):** make the plist and wrapper agree on one view. Either
(A) `Program = <jbroot>/usr/sbin/shshd` with no wrapper (the binary is already
setuid and entitled, so the shell is not needed), or (B) keep the wrapper but
make it `#!/bin/bash`-free and exec the absolute jbroot path
`<jbroot>/usr/sbin/shshd`, with `ProgramArguments[0]` matching `Program`.
Do not patch the plist by hand on device; it is owned by `shshd` and is
rewritten by `roothide-fixlinks`/`tweaksign` (both plists show `__Patched`
true). The change belongs in `device/install_bootstrap.sh` or the Liter8
bootstrap patcher so it survives package updates. Verification: `launchctl
print` shows `last exit code = 0` and the daemon stays up, or exits 0.

## 5. F4 (low, still open): `gpsd` exits 255 after each GNSS session

Facts [HW]:
- `com.apple.gpsd` runs as `_gpsd` (uid 267) from `/rootfs/usr/libexec/gpsd`
  (arm64e, not present in the jbroot view; `launchctl` finds it through the
  real root).
- `KeepAlive = { AfterInitialDemand, SuccessfulExit = false }` (binary plist),
  `minimum runtime 10`, `exit timeout 3`.
- 33 runs in ~2 h, `last exit code = 255`, process alive for minutes each time.
- A 90 s `-p gpsd` debug stream showed a full normal session: XPC from
  `locationd`, `createDevice`, GNSS timer ticks, then on demand release:
  `#gdm,Preparing for termination,reason,#bps,stopDevice,1` ->
  `#gdm,destroyDevice,Immediate exit` -> `NvStore,flushPermanent` ->
  `#runtime,delayExit,exitNow` -> `#runtime,forceExit,reason,delayExit`.
  No exception, no `FatalCommError`, no crash report.

Interpretation [INFER]: the 255 is gpsd's own exit status on the deliberate
teardown path (BSD `-1` exit), and `SuccessfulExit = false` then makes launchd
respawn it on the next demand. It is not a crash, and it does not touch
location services (`locationd` is stable, one run). Whether the status is
intended is a question for gpsd's design, not for this kernel.
**Discriminating test:** with `locationd` idle, check whether 255 appears only
after a session ends and whether a 0 exit ever occurs. **Fix, if it matters:**
none on the Liter8 side; a launchd `KeepAlive` override would only mask it.

## 6. F5 (low, still open): `chronod` `query_displays()` abort

`chronod-2026-12-21-212416.ips`: launched 21:23:57.8, captured 21:24:05.0
(86 s uptime), `EXC_CRASH/SIGABRT`, `abort() called` [LOG]:

```text
abort -> query_displays() +0x102ea0 [QuartzCore] -> ensure_displays()
  -> +[CADisplay displays] -> -[_UIScreenInitialDisplayConfigurationLoader initialDisplayContext]
  -> +[UIScreen initialize] -> ... -> SwiftUI EnvironmentValues._configureForPlatform
  -> ChronoKit
```

`l8hybrid27.dylib` is loaded; no Liter8 frame is in the stack [LOG]. The known
analysis (`ROUND9_R8_FINDINGS` §4b, `2026-12-19-hybrid27-round7-gap-inventory.md`
L-3) says a 5 s cold-boot race with `backboardd` that self-recovers in ~3 s.
This boot fits: `chronod` runs now as pid 269 with runs 2 [HW].
**Fix design:** none until the race is measured again; if it recurs without a
`backboardd` storm, the fix belongs in the hybrid27 QuartzCore/UIKit shim that
answers `CADisplay` queries during early boot, not in `chronod`.
**Open question:** the abort is `__assert_rtn`-shaped inside `query_displays`,
so capturing the assert string (not available in the report) is the next step.

## 7. F6 (low, still open): `webinspectord` exit 1

`com.apple.webinspectord.plist` (UserName `mobile`, `MachServices
com.apple.webinspector`, `Program = /System/Cryptexes/App/usr/libexec/webinspectord`)
[HW]. `launchctl` shows `runs = 1`, `last exit code = 1`, not running.

The binary exists in the real rootfs and is reachable from the jbroot view
(`test -x` succeeds), but this boot has **no App cryptex mount**: `mount`
lists only the OS System volume and Data/Preboot/xarts/baseband/hardware
volumes, and `/System/Cryptexes` is absent from both views [HW]. The Safari
family that shares the path mostly has not run either (`browserkitd` 0 runs),
while `webbookmarksd` and `passwordbreachd` do run, so the cryptex files are
visible to some processes but not all - the exact path view differs per process
and is [UNVER] here.

The binary also declares `seatbelt-profiles = [webinspectord]`, and no
`webinspectord.sb` exists under `/rootfs/System/Library/Sandbox/Profiles`
(only `com.apple.doorsd.sb`) [HW]. That is a second plausible cause [INFER]:
a missing sandbox profile makes `sandbox_init` fail, and the daemon exits 1.

**Proper fix:** no Liter8 change until the two causes are separated. Next test:
run the binary manually as `mobile` from a shell and read the exit reason
(`sudo -u mobile /System/Cryptexes/App/usr/libexec/webinspectord`), or check
`oslog` for `sandbox`/`seatbelt` lines for that pid. If it is the profile, the
missing `.sb` files are a userland-transplant gap and belong in the hybrid
userland fixups with a manifest of required sandbox profiles.

## 8. F7 (low, refined): Xrash watches shadow directories

Measured this boot [HW]:
- `wiki.qaq.xrashd` (user/501) `WatchPaths` = `/private/var/mobile/Library/Logs/
  CrashReporter`, `/private/var/root/Library/Logs/CrashReporter`,
  `/Library/Logs/CrashReporter`; runs 6, last exit 0.
- **Through a jbroot-view tool all three are empty or absent, but on the real
  Data volume `/rootfs/private/var/mobile/Library/Logs/CrashReporter` holds 82
  `.ips` files** (newest `Music` 22:33) and `/rootfs/Library/Logs/CrashReporter`
  holds 2. `osanalytics/DiagnosticReports` holds 708.
- `xrashd` is a real-root process (`UserName root`), so it sees the real
  directories and is *not* blind. Its `notice.plist` now announces up to
  `Music-2026-12-21-223310.ips`, `announced = 111`, cursor advanced to
  2026-12-21 15:33 [HW].
- Its SQLite cache is still stale: 689 rows, `max(last_seen)` 2026-12-20
  02:24:36 [HW].

Correction to R9 #1: the daemon's watched paths are correct; the empty listing
was the jbroot path view (F8). The remaining defect is the stale
`ReportMetadata.sqlite` and the missing mobile/root directories in the jbroot
view. **Fix:** none in Liter8; if the operator wants Xrash's library complete,
`DiagnosticReports` should be added to its watch list by the package author.

## 9. F8 (low, refined): `AppGroup/var` shadows `mobile/Library` for CLI tools

Real root: `/private/var/mobile/Library` has 169 entries, including `Logs`.
jbroot view (`<appgroup>/var/mobile/Library`): 12 entries, no `Logs` [HW].
Consequence: any shell or script run through `tools/sshdev` that looks at
`/var/mobile/Library/Logs/...` gets "No such file or directory" while the files
exist. This is the documented RootHide AppGroup split (`ROUND8_VAR_MOBILE_VIEW.md`)
and not a daemon defect, but it silently misleads every on-device check written
that way. **Fix design:** `device/setup_shell.sh`/`zshrc` could define an
`avar()` helper that prefixes `/rootfs` for `/var` paths, and the runbook
(`IPHONE11_6_IOS27_HYBRID_RUNBOOK.md:427`) plus `device/shell/zshrc:77` (the
`crashes` alias) should use `/rootfs/var/mobile/Library/Logs/CrashReporter`.

## 10. F9: `mediaanalysisd` Metal abort - not reproduced

`com.apple.mediaanalysisd` is running (pid 472, one run, never exited) [HW].
No report on this boot; the 2026-12-21 07:18 report predates it [HW]. Round 9's
report actually faulted in `_NSMutableDataGrowBytes` (`__CFReallocationFailed`),
while the Metal-belief came from an earlier boot; both are memory-pressure
shapes. Left as R9, no new evidence.

## 11. F10 (new, medium for the app): `Music` aborts on `-[__NSDictionaryM length]`

`Music-2026-12-21-223310.ips` [LOG]: `EXC_CRASH/SIGABRT`,
`NSInvalidArgumentException: -[__NSDictionaryM length]: unrecognized selector
sent to instance 0x...`, faulting thread main:

```text
objc_exception_throw -> -[MPIdentifierSet personalizedStore] +0x31c2f0 [MediaPlayer]
 -> -[MPIdentifierSet msv_jsonValue] +0x32084c -> MediaPlaybackCore
 -> -[MPCModelGenericAVItem _updateContentItemIncludingPlaybackState:]
```

`lhook` and `l8hybrid27.dylib` are loaded; no Liter8 frame is in the stack
[LOG]. A dictionary is being sent a `length` selector, i.e. an NSString-typed
property holds an NSDictionary - a userland ABI drift between `MediaPlayer`
and `MediaPlaybackCore` (`24B156` on the hybrid). [INFER] the fix belongs in
the music userland shim, if one exists, or is an Apple-side inconsistency.
**Next step:** check whether the app is stable when the same track is played
twice; compare `MediaPlayer`/`MediaPlaybackCore` versions against the 22H390
userland.

## 12. Live log and `dmesg` sweep [LOG]

Windows: 30 s notice (3 607 lines), 40 s info (8 365), 30 s debug (106 362).

| source | top emitters |
| --- | --- |
| notice | `locationd`, `cfprefsd`, `bluetoothd`, `wifid`, `WirelessRadioManagerd`, `searchpartyd`, `mDNSResponder`, `backupd`, `trustd`, `powerexperienced`, `audiomxd`, `backboardd` |
| info | `locationd` 1 477, `kernel_task` 404, `wifid` 381, `trustd` 250, `bluetoothd` 211, `mDNSResponder` 159, `WirelessRadioManagerd` 117, `cfprefsd` 108, `powerexperienced` 82, `audiomxd` 63 |

Recurring non-fatal noise, unchanged from Round 9:
- `cfprefsd`: `Couldn't open <private> due to No such file or directory`.
- `powerexperienced`: `Failed to update CLPC with power target for workload
  {1,2}` (`CLPCErrorDomain -536870207`) and `Write failed for key '<private>'`.
- `audiomxd`: `MEMixerChannel.cpp:5044 GetParameters unimplemented for param 14`.
- `locationd`: `LYING about peerID, because it's nil!`, `#Warning Denying
  process assertion ... WirelessDiagnostics.framework`.

No jetsam kill, no watchdog trip, no `os_channel`, no `GSSCred`, no
`query_displays` in any window; every "watchdog" line is the normal
`Ping timer fired, resetting watchdog`. AMFI/sandbox denial lines: none beyond
the expected sandbox-extension successes.

`dmesg` (118-134 lines): Wi-Fi peer traffic, Lightning EIS pin measurement and
audio codec MCLK/RCO toggles, all `error: 0x0`; one
`memorystatus_perform_idle_demotion() timed out stuck process 128
[containermanagerd_system], moving to idle band` - a soft idle-band demotion,
not a kill [LOG]. No panic, no panic file.

## 13. Checked and clean

- `locationd`, `wifid`, `bluetoothd`, `apsd`, `identityservicesd`, `securityd`,
  `nsurlsessiond`, `CommCenter`, `powerd`, `dasd`, `runningboardd`,
  `backboardd`: running, one run, never exited [HW].
- No jetsam kill and no watchdog trip in the log windows [LOG].
- `com.jbboot`, `com.dropbear`, `com.liter8.ddi-services` running [HW].
- All six bootstrap launch daemons resolve an existing `Program` [HW].
- Xrash daemon healthy (exit 0) and its notices advance [HW].

## 14. Not verified

- What deleted `/usr/bin/dash` (F1) - needs a dpkg log review or a fresh
  bootstrap comparison.
- The `w2` value behind the CoreMotion assert (F2).
- Whether `webinspectord` exits because of the cryptex path or the missing
  sandbox profile (F6): both are present as facts, neither is proven to be the
  exit reason.
- The on-disk unified log: the `.tracev3` format on this userland is newer than
  the host `log` tool accepts, so only live windows were searched.
- `gpsd`'s intent for exit 255 (F4) - no source.
- Whether the `Music` abort is Liter8-independent (F10) - only the absence of a
  Liter8 frame supports it.

ISSUES
