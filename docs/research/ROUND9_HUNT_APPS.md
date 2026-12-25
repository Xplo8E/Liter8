# Round 9: proactive hunt across apps

Date: 2026-12-21
Target: `iPhone XS Max` (`iPhone11,6`, A12), iOS 27 userland `27.2.1` (`24B156`) on the `22H390` (`Darwin 24.6.0`) base,
RootHide `.jbroot-<REDACTED>`, read-only root SSH (`tools/sshdev`).
Scope: read-only live audit at HEAD `289f2d7`. No device writes, no restarts, no app launching, no code changes.

Excluded as already known: Photos lock/unlock black, wallpaper picker black, Photos avatar
green/corrupt, iCleaner Pro crash, Apple Music lossless, Measure/ARKit, Discord crash.

---

## 1. Environment and method

| Item | Value |
| --- | --- |
| Boot | `kern.boottime` 2026-12-21 06:10:17 (monotonic-clock seconds), uptime 3h38m at start of the audit |
| SpringBoard | restarted twice this boot (`launchctl print user/501/com.apple.SpringBoard` -> `runs = 3`), last exit reason `OS_REASON_RUNNINGBOARD` |
| App launchd domain | `user/501` (System domain holds no `UIKitApplication` jobs); 7 `UIKitApplication` jobs live at check time |
| Shell PATH | jbroot first: `<jbroot>/usr/bin:<jbroot>/usr/sbin:<jbroot>/bin:<jbroot>/sbin:/usr/bin:/bin:/usr/sbin:/sbin` |

Two tool families are on this device and **they disagree on path visibility**, so every claim
below names the binary that produced it:

| Tool | Links | Sees |
| --- | --- | --- |
| `/bin/ls`, `/bin/cat`, `/bin/sh` builtins (`test`, globs) | `libiosexec.1.dylib`, `libvrootapi.dylib` | the real root and `/private`, **not** `/rootfs` |
| `<jbroot>/usr/bin/{ls,cat,grep,sed,find,plutil,od}` (GNU) | `libiosexec.1.dylib` (+`libroothide` for `plutil`) | `/rootfs...`, **not** the real `/private` tree |
| `<jbroot>/usr/bin/find` is the only tool that crashed in this class (finding 4) | | |

`/rootfs` is not a mount point on this boot: `/` is the sole APFS mount (`/dev/disk1s1 on /,
sealed, read-only`), and `/private/var` is a symlink to
`<AppGroup>/.jbroot-.../var`, so `/rootfs` is a *prefix convention* resolved by the
libiosexec/libroothide pair, not a directory the kernel knows (Section 3.1).

---

## 2. Ranked findings

| # | Sev | Finding | Owner/layer | Evidence |
| --- | --- | --- | --- | --- |
| 1 | P3 | `SiriSearchFeedback` metadata reports are not on an ~11 min timer; 3 of the last 5 coincide within 2 s with a `LocalAuthenticationUIService` crash, and their agent string names `parsecd` + `photos/1` | Siri/CoreParsec, not firmware patching | §2.1 |
| 2 | P3 | `find` (GNU) SIGSEGV inside `_os_log_preferences_refresh` <- `os_log_type_enabled` <- `-[CFPrefsSearchListSource alreadylocked_copyValueForKey:]`; same `libsystem_trace` 27-vs-base ABI class as `GSSCred` in Round 8, now hitting an ordinary CLI tool | hybrid27 userland / `libsystem_trace` | §2.2 |
| 3 | P3 | LaunchServices `csstore` registers three app bundles that do not exist on disk (`AutoSettings.app`, `GameOverlayUI.app` at `/Applications`, `NanoPhone.app`); 32 registered `/Applications/*.app` paths in total are absent | hybrid rootfs inventory / lsrebuild | §2.3 |
| 4 | P3 | `com.apple.MobileSMS` data container is an empty 4 KB skeleton and it has no `applicationState.db` row and no `UIKitApplication` job, while its real data lives in `/private/var/mobile/Library/SMS`; `MobilePhone`/`MobileNotes` also lack rows, so the row gap alone is not Messages-specific | LaunchServices / app containers | §2.4 |
| 5 | P3 | `/private/var/root/Library/Logs/CrashReporter` is missing although `xrashd` lists it as a `WatchPaths` entry; `/Library/Logs/CrashReporter` exists with only `Baseband` and `Panics` | bootstrap / xrashd | §2.5 |
| 6 | P3 | Weather app SIGABRT inside `md::FrameGraphBuilder::build` with `(Data Abort) byte write Access flag fault` while touching `vtable for ggl::RenderTarget`; the same `AGXMetalA12` map/geo stack also crashes WeatherWidget (20) and WeatherPoster (23) | graphics/vision + Maps/Weather render graph | §2.6 |

No P1/P2 app-level defect beyond the already-filed set was found on this boot.

### 2.1 `SiriSearchFeedback` cadence and the passcode correlation

`bug_type 313`, 344 B, second line only:
`{"user_guid":...,"agent":"parsecd\/1 (iPhone11,6; iPhone OS 27.2.1 24B156) photos\/1","country_code":...,"session_start":<epoch>}`
(guids and country deliberately omitted). 23 such reports, 9 on this boot.

`session_start` deltas, oldest to newest of the tail:

```text
234938 delta=7152s   034942 delta=14404s  054409 delta=6867s   061234 delta=1704s
061308 delta=30s     080844 delta=6941s   084736 delta=2331s   091638 delta=1743s
092057 delta=243s    092919 delta=518s    093931 delta=551s    093950 delta=76s
```

The interval is not fixed. Alignment with `LocalAuthenticationUIService` crashes:

| LAUIS crash | SiriSearchFeedback | Delta |
| --- | --- | --- |
| 09:16:37 | 09:16:38 | 1 s |
| 09:17:35 | - | - |
| 09:20:55 | 09:20:57 | 2 s |
| 09:29:18 | 09:29:19 | 1 s |
| 09:31:55 | - | - |

Correlation, not causation: both are probably emitted when the same Photos passcode
prompt launches `LocalAuthenticationUIService`, and `parsecd` reports an agent string
that literally refers to `photos/1`. Round 8's "every ~11 min" impression is the
average of a bursty, event-driven cadence. The report carries no termination or
exception, so it is metadata, not a crash.

### 2.2 `find` crash in the `os_log` preference path

`find-2026-12-21-100051.ips` (an earlier one exists: `find-2026-12-20-172649.ips`):

```text
procPath : <jbroot>/usr/bin/find
exception: EXC_BAD_ACCESS / SIGSEGV, KERN_INVALID_ADDRESS at 0x102e208a1
framed:  _os_log_preferences_refresh +56 [libsystem_trace]
         os_log_type_enabled +772
         -[CFPrefsSearchListSource alreadylocked_copyValueForKey:]
loaded:  find, libiosexec.1.dylib, libintl.8.dylib, libvrootapi.dylib, libvroot.dylib,
         libroothide.dylib, roothideinit.dylib, libsystem_trace.dylib, CoreFoundation, Foundation
```

`libsystem_trace` comes from the iOS 27 userland while the kernel is `22H390`, exactly the
mismatch Round 8 recorded for `GSSCred` (`os_log_set_client_type` from `GSSCred+0xfacc`).
This is the first evidence that the mismatch kills a plain command-line tool, so any
operator diagnostic run with `find` can die mid-scan.

### 2.3 LaunchServices registration vs. disk

`<jbroot>/private/var/mobile/Containers/Data/InternalDaemon/<UUID>/Library/Caches/com.apple.LaunchServices-35651614-v2.csstore`
(11.6 MB, mtime 06:10, i.e. rewritten at boot) lists 275 `/Applications/*.app` paths.
255 exist on disk, 32 do not. Most are line-wrapped names (`Screen Time.app`,
`Text Message Filter.app`, ...) that do exist. The genuinely absent ones:

| Registered path | On disk |
| --- | --- |
| `/Applications/AutoSettings.app` | nowhere (`find / -maxdepth 5`) |
| `/Applications/GameOverlayUI.app` | only `/System/Library/CoreServices/GameOverlayUI.app` |
| `/Applications/NanoPhone.app` | nowhere |

Conversely all 267 `/Applications` entries are registered except
`DisplayCal.app` and `RepairCal.app`, which are `Contents/`-shaped macOS-style stubs
with no `Info.plist`. So the drift is small and probably harmless, but it means a
"registered app" lookup can return a bundle that cannot be launched.

### 2.4 Messages: empty container, no `applicationState.db` row, no app job

| Check | Result |
| --- | --- |
| `/Applications/MobileSMS.app` + `MobileSMS` executable | present |
| `csstore` entry `com.apple.MobileSMS` | present (53 related ids incl. extensions) |
| `applicationState.db` row `com.apple.MobileSMS` | **absent** (only `com.apple.mobilesms.compose`) |
| `com.apple.MobileSMS` data container | `500C6308-...` with empty `Documents`, `Library/{Caches,Preferences}`, `SystemData`, `tmp` (4 KB total) |
| Real message data | `/private/var/mobile/Library/SMS/sms.db` 8,060,928 B, mtime Dec 20 22:26, `LiteSegmentStore.db` mtime 10:09 |
| `UIKitApplication:com.apple.MobileSMS` | not present in `user/501` |

`applicationState.db` passes `pragma integrity_check` (`ok`, 167 app ids). Missing rows
are not Messages-specific: `MobilePhone` and `MobileNotes` have none either, while
`mobilemail`, `mobilecal`, `mobiletimer`, `mobilesafari`, `mobileslideshow` and
`Passbook` do. A row only appears once the app has been launched and saved state, so
this is weak evidence, not a defect. What is Messages-specific is the empty container
next to an 8 MB database elsewhere.

### 2.5 Root crash directory missing

```text
xrashd plist WatchPaths: /private/var/mobile/Library/Logs/CrashReporter   exists (71 entries)
                         /private/var/root/Library/Logs/CrashReporter    MISSING
                         /Library/Logs/CrashReporter                     exists (Baseband, Panics)
```

`/private/var/root/Library/Logs` exists with a single subdirectory. Root-owned crashes do
still land in the mobile directory (several `.ips` there are `root:_analyticsusers`), so
the impact is unknown; the watcher entry just never fires.

### 2.6 Weather render-graph abort

Newest `Weather` report (`2026-12-19-175430.ips`, not this boot):

```text
exception : EXC_CRASH / SIGABRT
esr       : 2449473611  "(Data Abort) byte write Access flag fault"
frames    : md::FrameGraphBuilder::build(md::FrameGraphResourceRegistry*)
            md::PassList::updateGraphState(...)
            md::ita::EndFrameGraphPreparation::operator()(...)
            md::MapEngine::renderSceneSync(double) <- ggl::DisplayLink::onTimerFired
register  : "vtable for ggl::RenderTarget"
images    : AGXMetalA12, VectorKit, l8hybrid27, l8files, systemhook, lhook, libroothide
```

Report counts in `systemgroup.com.apple.osanalytics/DiagnosticReports`: `WeatherPoster` 23,
`WeatherWidget` 20, `Weather` 4, all before Dec 20, plus `Maps` reports. Whether this is
the same defect as the widget/poster aborts needs the matching symbolicated stacks; I
only read the Weather one. Round 8 judged Weather "working", which conflicts with 47
widget/poster reports, so that verdict should be treated as UI-level only.

---

## 3. Recurrences of already-filed items (new measurements only)

### 3.1 Path-view split (Round 8 A/B), one connection, repeated

```text
path                                          test -e  BSD ls  GNU ls  GNU cat  grep
/rootfs                                       N        FAIL    OK      -        -
/rootfs/Applications/AppStore.app/Info.plist   N        FAIL    -       3667 B   12 lines
/rootfs/private/var/mobile/Library/SMS/sms.db  N        FAIL    -       8060928  32135
/private/var/mobile/Library/SMS/sms.db         Y        OK      FAIL    FAIL      FAIL
/private/var/mobile/Library/FrontBoard/applicationState.db  Y  OK  FAIL  FAIL  FAIL
```

- `test -d /rootfs` fails in every one of 16+ probes across connections, while GNU `ls`
  succeeds in every one. So the split is per-binary, not per-call: libiosexec resolves
  the `/rootfs` prefix, the kernel never had it.
- `/bin/ls` itself links `libiosexec.1.dylib` and `libvrootapi.dylib`, yet behaves like
  the raw kernel for `/rootfs` and like the real tree for `/private`. The GNU tools
  (same `libiosexec`) behave the opposite way. That points at `libvrootapi` (only on the
  BSD tools) providing one translation and `libiosexec`/`libroothide` the other.
- `/usr/lib/libiosexec.1.dylib`, `libvrootapi.dylib` and `libroothide.dylib` are **jbroot-only**;
  every binary that links them at the real root resolves them through `@loader_path/.jbroot`
  (matches `dash`, `hcopy`, `h2` DYLD "Library not loaded: @rpath/libiosexec.1.dylib").
- Practical consequence for all future audits: no single tool view is complete, and
  "the file does not exist" from `test`/`stat`/BSD `ls` is not evidence of absence.

### 3.2 `LocalAuthenticationUIService` SIGSEGV (Round 9 regression-check item 1)

5 reports this boot: 09:16:37, 09:17:35, 09:20:55, 09:29:18, 09:31:55, all
`EXC_BAD_ACCESS/SIGSEGV` with the faulting frame
`objc_msgSend` <- `l8_unmanaged_initWithDataError +216` <- `-[PasscodeViewController passcodeViewPasscodeEntered:]`.
Loaded images include `l8localauth.dylib`, `lhook`, `libellekit`, `SpeedAds2k26`, `l8hybrid27`.
The deployed `l8localauth.dylib` is dated 09:33, **after** the last report, and no
`LocalAuthenticationUIService` report exists since. So the current binary is untested, not
proven fixed. No `LocalAuthenticationUIService` process was running at audit time.

### 3.3 Preferences watchdog hangs

7 reports this boot (06:12 to 07:13), all `bug_type 509`, e.g.
`process-launch watchdog transgression ... exhausted real (wall clock) time allowance of 20.00 seconds`
with `Elapsed total CPU time 39.480 s` (31% CPU), and later `scene-update ... 10.00 seconds`
with `42.370 s`. None since 07:13, which is consistent with the Round 9 note that the
re-arm loop is gone, but Preferences was not running at audit time, so "stayed up"
is not a property that holds now.

### 3.4 Others already on file

| Item | This audit |
| --- | --- |
| `dash`/`hcopy`/`h2` DYLD missing `@rpath/libiosexec.1.dylib` | 4 `dash` + 2 root-owned binaries, latest 09:56 |
| `us.diatr.shshd` `EX_CONFIG` 78 | `Program` is jbroot `/bin/sh`, `ProgramArguments[0]` `/usr/bin/sh` (absent), wrapper `#!/bin/sh` then `exec /usr/sbin/shshd` (jbroot-only) |
| `gpsd` exit 255 | `runs = 43`, `KeepAlive SuccessfulExit=false`, no crash report |
| `chronod` `query_displays()` abort | 1 report 06:10 |
| `cameracaptured`, `mediaanalysisd` aborts | 2 + 1 reports, no l8 frame |
| `coreauthd` 08:45 abort | `-[NSXPCEncoder _checkObject:]` reply encoding (the `289f2d7` target), pre-dates the 09:33 deploy |
| `WidgetRenderer_Default` 06:11 SIGTRAP | see the note in §4 |
| `nexusd`, keybag modes | not re-measured in this slice |

---

## 4. Checked and clean

| Area | Measurement | Result |
| --- | --- | --- |
| App inventory | 267 `.app` in `/Applications`, 50 placeholders in `/System/Library/AppPlaceholders`, 6 sideloaded user apps, 9 jbroot apps | All named apps exist; `Translate`, `TV`, `Clock` were only name mismatches (`SequoiaTranslator` = `com.apple.Translate`, `AppleTV` = `com.apple.tv`, `MobileTimer` = display name "Clock") |
| App bundle integrity | For every `/Applications/*.app`: `Info.plist` present and `CFBundleExecutable` resolves to an existing file | 256 checked, **0 missing executables**; `DisplayCal`/`RepairCal` are `Contents/` stubs |
| User apps `MinimumOSVersion` | all 13.0 to 18.0, SDKs `iphoneos16.2` to `iphoneos27.1` | Nothing claims a newer OS than the device reports |
| jbroot apps | `Inspector`, `Xrash`, `iGhostVT`, `irisin` (27.1), `Sileo`, `RootHide` (26.2), `Patcher` (26.5), `iCleaner` (15.5), `TrollStoreLite` (no keys) | Consistent with the installed packages |
| LaunchServices | `csstore` 11.6 MB rewritten at boot 06:10; 255/275 app paths valid | §2.3 |
| `applicationState.db` | `pragma integrity_check` = `ok`, 167 app ids, WAL 10:36 | Healthy database |
| Data containers | 272 containers, all with metadata; 225 are 4 KB skeletons | Large ones are the expected apps (Safari 283 MB, iBooks, AppStore, Weather, ...) |
| Safari | `MobileSafari` app job live, `com.apple.mobilesafari` in `csstore` + `appState`, 283 MB data container with `Library/Safari`, `WebKit`, `Cookies`, `HTTPStorages` | No Safari-specific defect found |
| Browser engine | 9 `BrowserEngineKit.Intermediary` reports (12-17 to 12-18), all `EXC_BREAKPOINT` in `sleep$NOCANCEL` | Idle watchdog, not a WebKit crash |
| Crash storage | Mobile CrashReporter 71 files, osanalytics 701; root and `/Library` dirs empty | §2.5 for the missing root dir |
| App jobs | `user/501` has 7 `UIKitApplication` jobs; `MobileSMS`, `MobilePhone`, `MobileNotes`, `MobileTimer`, `MobileMail` absent | Only `MobileSMS` has the extra container anomaly (§2.4) |

Note on `WidgetRenderer_Default-2026-12-21-061103.ips`: the triggered thread's top frames
I read are `_platform_strcmp_noMTE` <- `objc::SelectorHashTable::get` <-
`dyld4::APIs::_dyld_get_objc_selector` <- `sel_lookUpByName` <- `NSResolvedSelectorForName`
<- `NSKeyValueMethodForPattern`, terminated `Trace/BPT trap: 5`. `ROUND9_XRASH_AND_CRASHES.md`
summarises the same process as a Swift conformance-cache trap; one of the two readings is of
a different thread or report and should be re-checked before either is quoted.

---

## 5. Not verified

- Interactive behaviour of any app: no app was launched (`uiopen` deliberately not used), so
  Safari, Messages, Mail, Maps, Calendar, Notes, Clock, Reminders, Wallet, App Store,
  Shortcuts, Siri, Podcasts, Books, Voice Memos, Calculator, Compass, Translate, Find My,
  Contacts, Phone, Home, Health, Fitness, Stocks, Freeform, Journal, Photos, Camera,
  Files, Weather, Music, Settings, Sileo, irisin, TrollStore Lite, Patcher, iGhostVT and
  Xrash were judged only by process, registration, container and crash-report state.
- No `.ips` exists for most of those apps in either crash directory; that is absence of
  evidence, not proof they work.
- Unified log: there is no `log`/`oslog` on the device and `strings` is absent, so `.tracev3`
  was only read heuristically (printable-run extraction). Messages such as sandbox denials,
  Metal pipeline misses and missing dylibers are therefore counted, not attributed.
- Third-party crash reports (Discord and the other sideloaded apps) were not de-symbolicated.
- `xrashd` data: only `wiki.qaq.xrash.plist` (`ReportLibrary.seenIDs`) and the daemon state
  (`runs = 31`, last exit 0, not running) were readable.
- Cellular, SEP-backed features, Face ID: out of scope.

---

## 6. Commands

| Command | Result |
| --- | --- |
| `tools/sshdev 'sysctl kern.boottime; uptime'` | 06:10:17 boot, up 3h38m |
| `tools/sshdev 'launchctl print user/501'` | 7 `UIKitApplication` jobs |
| `tools/sshdev 'plutil -show <xs>; plutil -key <k> <ip>'` | app inventory, per-binary path views |
| `tools/sshdev 'grep -ao ... <csstore>'` | 275 registered app paths |
| `sqlite3 /tmp/r9_as.db 'pragma integrity_check'` | `ok` (db copied with `/bin/cat`, read-only) |
| `tools/sshdev '/bin/cat <Persist/*.tracev3> \| tr -c [:print:] \n \| grep ...'` | heuristic log counts |

ISSUES: no new P1/P2, six P3 observations above. The strongest new lead is §2.1
(`SiriSearchFeedback` tracks the passcode UI, not a timer) and §2.2 (`find` now dies in the
same `libsystem_trace` ABI class as `GSSCred`).

Next: re-run the `LocalAuthenticationUIService` passcode flow once and check whether a
report appears after 09:33 (the current dylib has never been exercised) - that is the
smallest test that separates "fixed" from "untested".
