# Round 10: proactive app-level sweep on the 2,105-record boot

- **Date:** 2026-12-21 (device clock; checks ran 21:31-22:55)
- **Repo:** Liter8, `main`, HEAD `630ba94`. This report is the only repo change.
- **Mode:** research sub-agent, strictly read-only on device. No app launched or killed, no
  container/cache/csstore mutated, no job restarted, no reboot.
- **Target:** iPhone XS Max (`iPhone11,6`, board `D331p`, A12 `T8020`), hybrid iOS 27 userland
  `24B156` on the `22H390` kernel (`Darwin 24.6.0`, `xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`),
  RootHide `.jbroot-<HEX>`, `lhook` enabled.
- **Boot:** `kern.boottime` 2026-12-21 21:23:47, `bootSessionUUID` `92414F83...`, uptime ~1h at start.
- **Prior research read:** `AGENTS.md`, `ROUND9_HUNT_APPS.md`, `ROUND9_XRASH_AND_CRASHES.md`,
  plus `ROUND10_R9_BOOT_VERIFY.md`, `ROUND10_DISCORD_ELLEKIT.md`,
  `ROUND10_PHOTOS_AVATAR_PROBE.md`, `2026-12-19-hybrid27-round6-maps-weather-findmy.md`,
  `2026-12-19-hybrid27-round4-springboard-ui.md`.

Evidence classes: **[HW]** measured on the device this session, **[LOG]** crash/analytics
report text, **[STATIC]** host-side reading of repo source or an extracted binary,
**[INFER]** reasoned from evidence, **[UNVER]** not checkable read-only today.

Redaction: serial, ECID, UDID, hostname, jbroot suffix, crash-reporter key and container
UUIDs are omitted or shortened.

---

## 1. Verdict

`ISSUES`. No P1 app-level regression from the `2,105`-record boot. One new app crash this
boot (`Runner`), and ten of the eleven rootfs app crashes in the last 24 h are one shared
defect class.

| Rank | Sev | Finding | Section |
| --- | --- | --- | --- |
| 1 | P2 | `SpringBoard` SIGABRT in the `CoreMotion` `CMWakeGesturePhone` assertion, **twice this boot** (21:24:15, 21:24:21); third occurrence since 12-19. The assert site was already located in Round 4 but never fixed | §3.1 |
| 2 | P2 | `Runner` (notes.3u) SIGSEGV in `-[UINibDecoder dealloc]` -> `objc_release_x8` faulting at `0x1` when a `UIStoryboard` is destroyed on the FrontBoard callout queue. New this boot | §3.2 |
| 3 | P2 | Network-Userland `os_channel_init_ring` `EXC_BREAKPOINT` storm: 215 reports in 74 min, all on one boot (12-19), across 29 processes and 15 app/widget processes. Same class as the earlier `os_channel` storm boot but not the same process mix | §3.3 |
| 4 | P2 | `find` SIGSEGV recurs (10:00:50 this boot, 12-20 on the last). It is **not** path-related: it dies in fork's pre-exec child, in the locale/`CFPreferences` -> `os_log` path. It did **not** reproduce in 20+ scoped runs today | §3.4 |
| 5 | P3 | `VectorKit` Metal texture abort (Weather map, MapKit `SnapshotService`) is the already-designed `map_shared_pair` skew, now fixed in the `2,105`-record boot, and the last such report is 12-19. Weather and Maps do run now | §3.5 |
| 6 | P3 | LaunchServices registers 11 app paths that do not exist on disk (9 jbroot apps under `/Applications`, `AutoSettings.app`, `NanoPhone.app`, `GameOverlayUI.app`) | §3.6 |
| 7 | P3 | `com.apple.MobileSMS` data container is still a 4 KB skeleton (89 bytes of content) while `sms.db` (8,105,984 B) lives in `/private/var/mobile/Library/SMS`; `applicationState.db` now **has** the `com.apple.MobileSMS` row | §3.7 |
| 8 | P3 | No `WebKit.WebContent` / `Networking` / `GPU` service exists in either launchd domain; `MobileSafari` is running but no WebKit helper is | §3.8 |
| 9 | P3 | `chronod` SIGABRT in `query_displays()`, and `LaunchServices`/`csstore` and Xrash blind spots carried from Round 9 | §3.9 |

---

## 2. Method and path-view caveat

| Step | Command (read-only) |
| --- | --- |
| identity | `date`, `sysctl kern.boottime kern.bootsessionuuid kern.version kern.osversion hw.model` |
| reports | `tar cf -` over the three CrashReporter directories, parsed on the host |
| jobs | `launchctl print user/501`, `launchctl print user/501/<label>` |
| processes | `ps axo pid,ppid,stat,etime,comm` |
| containers | `plutil`, `du -sk` over `Data/Application/*/` metadata plists |
| no `find` for inventory | `/bin/ls` and shell loops only (§3.4) |

The path-view split from Round 9 is confirmed but **changed shape** on this boot [HW]:

- The kernel's `/private/var` is a **symlink to the jbroot**:
  `/private/var -> /rootfs/private/var/mobile/Containers/Shared/AppGroup/.jbroot-<HEX>/var`.
  `ls -di` shows the same inode for `/private/var/mobile/Library/SMS` and
  `/rootfs/private/var/mobile/Library/SMS` (inode `26575`).
- `/rootfs` is still not a real directory: `test -d /rootfs` is false and BSD `ls` cannot see
  it, while the GNU tools (via `libiosexec`) can.
- The GNU tools truncate some `/private/...` listings that BSD lists fully. Example: GNU
  `ls /private/var/mobile/Library` returns 11 entries (the jbroot's own), BSD returns 168:
  `/private/var/mobile/Library` itself is the real 24B156 tree, and the jbroot's
  `var/mobile/Library` is a bind of it. `SMS` is present in both views and only
  `du`/`ls` of `/private/...` via GNU tools reports it missing.
- Consequence: "does not exist" from one tool is not evidence of absence. Every path claim
  below names the tool.

---

## 3. Findings

### 3.1 `SpringBoard` aborts in `CoreMotion` `CMWakeGesturePhone` (P2, recurring)

Two reports this boot, 9 s apart, both `EXC_CRASH`/`SIGABRT`, both on
`com.apple.CoreMotion.CMWakeGesturePhonePrivateQueue` [LOG][HW]:

```text
__pthread_kill -> pthread_kill -> abort -> __assert_rtn
   ? [CoreMotion +0xc1b9c]
   ? [CoreMotion +0x3a1d0]
_dispatch_call_block_and_release -> ... -> start_wqthread
```

`launchctl print user/501/com.apple.SpringBoard` now shows `runs = 4`,
`last terminating signal = Killed: 9`. The report files themselves are named
`SpringBoard-...-212428` while the captures are 21:24:15 and 21:24:21, so the timestamp
comes from when the report was written, not when the process died.

Occurrences with the identical stack: 2026-12-19 10:36:41 (`8E198D37`), 2026-12-21 21:24:15
and 21:24:21 (`92414F83`). `audiomxd` hit the same assertion on 12-20.

Round 4 already located the assert site [STATIC from that report]:
`+[CMWakeGestureManager toPropertyC:]`, `CMWakeGesturePhone.mm:591`, `cmp w2, #0xc; b.hs assert`
at `CoreMotion +0xc1b9c`, with the caller passing `w2 >= 0xc`. The value's source in `AOP`/
motion events was never proven, and nothing was patched.

Why this matters for an app-level sweep: it kills the UI shell, not one app, so every app
in the foreground loses its scene, and it repeats on a device sitting still.

Fix design (see §4.1).

### 3.2 `Runner` (notes.3u) SIGSEGV in `UINibDecoder` dealloc (P2, new)

`Runner-2026-12-21-212734.ips`, `EXC_BAD_ACCESS`/`SIGSEGV`, `KERN_INVALID_ADDRESS at 0x1`,
`objc_release_x8` faulting on `0x1` [LOG]:

```text
objc_release_x8 [libobjc]
-[UINibDecoder dealloc] [UIFoundation]
-[UINibStorage .cxx_destruct] [UIKitCore]
object_cxxDestructFromClass -> objc_destructInstance_nonnull_realized -> _objc_rootDealloc
-[UINib dealloc] [UIKitCore]
-[__NSDictionaryM dealloc] [CoreFoundation]
-[UIStoryboard dealloc] [UIKitCore]
AutoreleasePoolPage::releaseUntil -> objc_autoreleasePoolPop
-[FBSWorkspace _calloutQueue_executeCalloutFromSource:withBlock:] [FrontBoardServices]
-[FBSWorkspaceScenesClient _callOutQueue_sendDidCreateForScene:transitionContext:completion:]
```

The process launched at 21:27:32 and died one second later, during scene creation, while
releasing a storyboard nib whose decoder holds a corrupted ivar (`0x1`). `lhook`,
`roothideinit` and `libroothide` are loaded; no Liter8 frame is in the faulting stack, so
causation is unproven. Earlier `Runner` crashes on other boots (12-19) are a different
signature (`class_conformsToProtocol` / `_realizeSettingsExtension`), so this is not a
single known defect.

### 3.3 Network-Userland `os_channel_init_ring` `EXC_BREAKPOINT` storm (P2, historical boot)

215 reports on boot `B8D613A6` (2026-12-19 13:29:12 -> 14:43:26), every one
`EXC_BREAKPOINT`/`SIGTRAP`, `Abort Cause 1`, top frames [LOG]:

```text
os_channel_init_ring +264 [libsystem_kernel]
os_channel_create_extended +1288 [libsystem_kernel]
nw_channel_create_with_attributes [Network]
nw_endpoint_flow_attach_channel_protocol(...) -> ... -> nw_path_evaluator_force_update
```

It hits 29 processes, among them app/widget processes: `WeatherWidget` 20, `Weather` 2,
`StocksWidget` 1, plus `networkserviceproxy` 19, `bluetoothd`, `identityservicesd`,
`remoted`, `mDNSResponder`, `apsd`, `cloudd`, `Discord`, `SpringBoard`. The exception code
is `0x1, 0x23cf9e6e4`-style with no symbolication for the kernel frame, so the kernel-side
cause is not visible from the report. Same family as the "`os_channel` storm" boot in
`ROUND9_XRASH_AND_CRASHES.md`, different process mix, and no report of this class since
12-19 on any later boot.

### 3.4 `find` SIGSEGV: recurs, cause is the locale/`CFPreferences` path, not the search tree (P2)

Two reports exist, `find-2026-12-20-172649` (`8777AE7D`) and
`find-2026-12-21-100051` (`4E484F96`), both [LOG]:

```text
beforePC words: ... 0x91001114        atPC words: 0x39400917, 0xf90007ff, 0x902f7dc8, 0xf942f900, ...
exception: EXC_BAD_ACCESS / SIGSEGV / KERN_INVALID_ADDRESS at 0x0000000102e208a1
asi: crashed on child side of fork pre-exec
_os_log_preferences_refresh +56 [libsystem_trace]
  os_log_type_enabled +772
  -[CFPrefsSearchListSource alreadylocked_copyValueForKey:]
  ... CFPreferencesCopyAppValue
  LocaleCache.preferredLanguages(forCurrentUser:) [Foundation]
  @objc static NSLocale._preferredLanguagesForCurrentUser(_:)
  CFLocaleCopyPreferredLanguages -> ? [libintl.8.dylib]
```

`libsystem_trace` is `base 0x19de2a000`, uuid `db975691-...` in both reports, fault address
`0x102e208a1` = `libintl.8.dylib` base `0x10296c000` + `0x4b48a1`, i.e. a garbage pointer
roughly `4.7 MB` past a `0x18000`-byte image. `atPC` is `ldrb w23, [x8, #9]` (`0x39400917`) on
a relocated pointer `0x902f7dc8`/`0xf942f900` (`adrp`+`ldr`) from the GOT.

Re-run attempts today [HW]: 20+ scoped `find` invocations (absolute and relative roots,
`-exec`, `-type d`, `-name`) over `/Applications`, `/rootfs/Applications` and
`/private/var/mobile/Library`. All returned exit 0. So the crash is
**intermittent**, needs the fork/pre-exec + `CFLocale` initialisation window, and is not
triggered by any particular tree.

The `libsystem_trace` binary is not readable as a file (it lives inside the 27-userland
dyld shared cache at `/private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld/`,
82 files, cache uuid `07ef4a9a-...`). The exact instruction inside `_os_log_preferences_refresh`
could therefore not be pinpointed today without extracting the cache on the host, which is
a separate task [UNVER]. What is measured: the fault is in `_os_log_preferences_refresh+56`,
called from `os_log_type_enabled+772`, during a fork child's locale setup.

### 3.5 `VectorKit` Metal texture abort is the `map_shared_pair` skew, now fixed (P3)

Weather and `com.apple.MapKit.SnapshotService` abort in
`ggl::MetalResourceManager::newTexture` [LOG] (2 + 2 reports, 12-19). Round 6 designed the
`map_shared_pair` stride fix; `ROUND10_PHOTOS_AVATAR_PROBE.md` confirms the `2,105`-record
boot carries both `IOSurfaceShared` records (`0x52801a02`, `0x52801a05`) [exact-firmware].
No such report exists after 12-19, and `Weather` (pid 51566) and `chronod` are running now
[HW]. The separate `FrameGraphBuilder::build` -> `ggl::RenderTarget` register dump in
`Weather-2026-12-19-175430` is on the same abort path but a different thread frame; I could
not confirm it is the same root cause without the VectorKit disassembly [UNVER].

### 3.6 LaunchServices `csstore` drift (P3)

`csstore` (11,534,336 B, rewritten 21:53) registers 276 `/Applications/*.app` paths; `/Applications`
holds 267 entries, 266 of them `.app`. Registered but absent from the real view [HW]:

- `AutoSettings.app`, `NanoPhone.app` - nowhere on disk (also absent under `/rootfs`,
  `/System/Applications`, CoreServices).
- `GameOverlayUI.app` - only at `/rootfs/System/Library/CoreServices/GameOverlayUI.app`, not
  at `/Applications`.
- `Inspector`, `Patcher`, `RootHide`, `Sileo`, `TrollStoreLite`, `Xrash`, `iCleaner`,
  `iGhostVT`, `irisin` - these **do** exist, at the jbroot's `/Applications`; BSD `ls`
  cannot see them, GNU `ls` can (9 entries). So this half is a view artifact, not drift.

`DisplayCal.app` and `RepairCal.app` are `Contents/`-shaped stubs with no `Info.plist`.
Every other `/Applications/*.app` has an `Info.plist` and a resolvable `CFBundleExecutable`
(0 missing executables) [HW].

### 3.7 Messages data container (P3)

| Check | Result |
| --- | --- |
| Data container for `com.apple.MobileSMS` | `500C6308-...`, metadata `MCMMetadataIdentifier = com.apple.MobileSMS`, class 2 |
| Container contents | `Documents`, `Library/{Caches,Preferences}`, `SystemData`, `tmp`; `du -sk` = **4 KB**, all empty |
| Real message data | `/private/var/mobile/Library/SMS/sms.db` **8,105,984 B** (mtime 17:58), `LiteSegmentStore.db` 69,632 B |
| `applicationState.db` | `pragma integrity_check` = `ok`, 168 app ids, 297 kvs; the `com.apple.MobileSMS` row **exists now** (Round 9 did not see it), `com.apple.mobilesms.compose` too |
| `UIKitApplication:com.apple.MobileSMS` | still no job in `user/501` |

So Round 9's "missing `applicationState.db` row" is no longer true; the empty container next to
an 8 MB database elsewhere is unchanged and still unexplained. Not a defect by itself:
Messages stores its data in the shared `SMS` library path, and the container may only hold
app-private caches.

### 3.8 WebKit helper services absent (P3)

`MobileSafari` is running (pid 46371 / 4224) and the `com.apple.mobilesafari` `UIKitApplication`
job is live [HW]. But `launchctl print user/501/com.apple.WebKit.WebContent` returns "Could not
find service", and the same for `Networking` and `GPU`; `ps` shows no WebKit helper process.
`SafariViewService.app` exists in the 27 userland. Whether Safari spawns those helpers lazily
(so their absence now is normal) or the services are missing from this hybrid's launchd
plists is [UNVER] read-only: the service plists live in the rootfs and the check would need a
`launchctl` lookup per label, which I did for three labels only.

### 3.9 Smaller items

| Item | Evidence | Note |
| --- | --- | --- |
| `chronod` SIGABRT `query_displays()` -> `ensure_displays()` -> `+[CADisplay displays]` at 21:24:05; `chronod` now `runs = 2`, running | [LOG][HW] | 23 reports over 8 boots; already filed (Round 9 §3.4, `ROUND9_XRASH_AND_CRASHES.md` finding 4) |
| `ResetCounter` (`bug_type 115`) 21:23:59: `Boot failure count: 1`, `Boot faults: wdog,reset_in1`, `Reset count: 0` | [LOG] | boot-failure counter from the previous boot, not a crash of this boot |
| Xrash blind spot | [HW] | `wiki.qaq.xrashd` watches the three CrashReporter dirs; the osanalytics shared group holds 708 reports while mobile holds 81 and `/Library` 2 |

---

## 4. Fix designs

### 4.1 `CMWakeGesturePhone` assertion (owner: CoreMotion/SpringBoard shim)

1. **Measure first:** hook or `dtrace` `toPropertyC:` on the `CMWakeGesturePhonePrivateQueue`
   to capture `w2` and the property id for one occurrence. Without that, a patch is a guess.
2. If the property is a wake-gesture capability the A12/AOP does expose in the 22H390 kernel
   but not in the 27 userland's expectation, clamp in a shim (return a supported value)
   rather than returning "no property".
3. Do not silence `__assert_rtn` globally: it also carries the `MTLReportFailure` and
   `query_displays` aborts, which are separate defects.
4. Regression test: reboot loop with the phone idle, assert no `CoreMotion` report for the
   boot, and confirm the wake gesture still wakes the display (hardware test).

### 4.2 `Runner` storyboard dealloc (owner: app / UIKit-27 userland)

1. Reproduce by launching notes.3u read-only-safe? It is not; a launch is a UI action, so
   this needs operator direction.
2. If it reproduces, the discriminator is which nib: enable `NSZombieEnabled`-style
   diagnostics is not available in production, so instead compare the `Runner.app` nib set
   against the 27 `UIFoundation` `UINibDecoder` ivar layout. A mismatch there is the same
   class as the other userland-ABI defects.
3. No Liter8-side patch is justified until an l8 frame or an ABI mismatch is shown.

### 4.3 `os_channel` storm (owner: Network userland / kernel ABI)

1. It has not recurred since 12-19, so the first step is detection, not patching: a
   `ReportCrash`-count watcher per boot (Xrash is blind, see §3.9).
2. If it recurs, the discriminating question is whether the `os_channel` ring parameters
   come from the 27 `Network` while the kernel channel implementation is 22H390. That is
   the same "userland/kernel ABI pair" class as `IOSurfaceShared` and would be a new
   kernel resolver, not a shim.
3. Do not treat the 12-19 storm as one process's bug: 29 processes is one shared cause.

### 4.4 `find` / `libsystem_trace` pre-exec crash (owner: hybrid27 userland ABI)

1. Host-side: extract `libsystem_trace` from the 24B156 dyld shared cache (the IPSW at
   `firmware-research/24B156` has the OS DMG; the cache is not in the mounted root, so it
   must come from the booted device's `/private/preboot/Cryptexes/OS/...` copy) and
   disassemble `_os_log_preferences_refresh+56` against the 22H390 kernel expectation.
2. Check `os_log`'s client-type / struct-size ABI: Round 8 saw `GSSCred` die in
   `os_log_set_client_type`, and `usermanagerd` dies there too (13 reports). The common
   factor is a struct passed by value whose size changed between 18.x and 27.
3. A shim in `l8hybrid27` for the small number of `os_log` entry points is the likely fix;
   patching `find` itself is not.
4. Test: `find / -xdev -maxdepth 4` in a loop (the child forks) until it crashes, then assert
   the fix removes it. Do not use unbounded `find` in tests.

### 4.5 `csstore` drift (owner: `lsrebuild` / hybrid rootfs inventory)

1. `AutoSettings.app` and `NanoPhone.app` registered but absent: check whether `lsrebuild`
   seeds from a manifest that includes placeholders (`/System/Library/AppPlaceholders` has
   50 entries) rather than from what is installed.
2. `GameOverlayUI.app` is registered at `/Applications` while the bundle is in
   `/System/Library/CoreServices`: the registration path is probably taken from a
   placeholder record.
3. Fix at rebuild time: register only paths that exist in the booted root's view, and treat
   the jbroot apps as present. Verify with a post-rebuild diff of registered vs on-disk.

### 4.6 Messages container (owner: container manager / launchd plists)

1. Confirm whether a `com.apple.MobileSMS` `UIKitApplication` job is expected in the 27
   LaunchServices set. If yes, its absence is the real defect and the empty container is a
   symptom.
2. Do not migrate `sms.db` into the container: Apple's own layout puts it in the shared
   `SMS` library path, which is what the device does.

### 4.7 WebKit helpers

1. Enumerate every `com.apple.WebKit.*` label from the rootfs `LaunchServices`/`Daemons`
   plists and compare with `launchctl print` for each. One command, read-only.
2. If the labels exist but are not loaded, that is a launchd-side finding; if they do not
   exist, it is a rootfs inventory finding.

---

## 5. Crash inventory (whole report set, deduplicated)

Source: 708 files in `systemgroup.com.apple.osanalytics/DiagnosticReports`, 81 in
`/private/var/mobile/Library/Logs/CrashReporter`, 2 in `/Library/Logs/CrashReporter`.
After removing byte-identical duplicates (the mobile and osanalytics copies are often the
same file) there are **740 unique reports** across **19 boots** [LOG][HW].

| Boot | Unique reports | Window / note |
| --- | --- | --- |
| `B8D613A6` | 247 | 12-19 13:29 -> 14:43, `os_channel` storm (§3.3) |
| `65FCF9C4` | 92 | 12-19 |
| `3C4FA575` | 84 | 12-19 -> 12-20, `GSSCred`, Patcher, Preferences |
| `B3378967` | 71 | 12-19, `cvmtl_one`, `PosterBoard`, Weather |
| `8777AE7D` | 50 | 12-20 -> 12-21, Round 8 boot |
| `4A38E4FE` | 39 | 12-16 -> 12-17 |
| `4E484F96` | 35 | 12-21 06:10 -> 21:11, previous boot (Round 9 counted 21 at 09:51) |
| `D50B2064` | 29 | 12-18 |
| (no boot uuid) | 25 | `SiriSearchFeedback` (bug 313) + `ResetCounter` (115) + 1 microstackshot |
| `8E198D37` | 18 | 12-19 |
| `F78B0415` | 16 | 12-16 |
| `1DC097F6` | 11 | 12-19 |
| `858B3D0E` | 7 | 12-16 |
| **`92414F83`** | **4** | **12-21 21:24 -> 21:27, current boot** |
| `701C8F74`, `73A84339`, `55A8F860` | 3 each | older |
| `820C80D5` | 2 | 12-16 |
| `6F0654B3` | 1 | 12-19 |

Report kinds: 749 `bug_type 309` (crashes), 25 `313` (SiriSearchFeedback metadata), 8 `509`
(Preferences watchdog stackshots), 2 `115` (ResetCounter), 1 `202` (CoreRoutineHelperService
microstackshot) before dedup.

Current boot, all four [LOG]:

| Process | Time | Exception | Top frames |
| --- | --- | --- | --- |
| `chronod` | 21:24:05 | SIGABRT | `query_displays()` -> `+[CADisplay displays]` |
| `SpringBoard` | 21:24:15 | SIGABRT | `__assert_rtn` -> `CoreMotion` (`CMWakeGesturePhone`) |
| `SpringBoard` | 21:24:21 | SIGABRT | same |
| `Runner` | 21:27:33 | SIGSEGV | `objc_release_x8` -> `-[UINibDecoder dealloc]` |

Previous boot `4E484F96` (06:10 -> 21:11): `Preferences` watchdog stackshots x7 (06:12-07:13),
`Discord` x6 (all in ElleKit `hook`, see `ROUND10_DISCORD_ELLEKIT.md`),
`LocalAuthenticationUIService` x5 (l8localauth passcode path, then the MKB XPC path),
`l8_ext_probe`/`l8_init_probe` x6, `Sileo` SIGKILL x2, `cameracaptured` x2,
`chronod`, `coreauthd`, `mediaanalysisd`, `WidgetRenderer_Default`, `find`, `h2`, `hcopy`.

Top recurring signatures across all 740 reports (3+ occurrences): `GSSCred` `os_log_set_client_type`
29, `WeatherPoster` XPC hang 23, `chronod` `query_displays` 23, `WeatherWidget`
`os_channel` 20, `cameracaptured` filter-renderer throw 20, `networkserviceproxy`
`os_channel` 19, `bluetoothd`/`identityservicesd`/`remoted`/`mDNSResponder`/`apsd`/`cloudd`
`os_channel` 11-18 each, `cvmtl_one` 18, `locationd` SIGBUS 17, `backboardd` SIGSEGV 17,
`fileproviderd` 17, `passd` 16, `replicatord` 16, `Discord` ElleKit `hook` 15,
`contextstored` 14, `intelligenceflowd`/`geod` 13-14, `usermanagerd` `os_log_set_client_type` 13,
`heic_big_probe` 15, `Patcher` dyld halt 10, `Sileo` dyld halt 9.

---

## 6. App-level status (read-only, no app launched)

43 `UIKitApplication` jobs are live in `user/501` [HW]. Named targets:

| App | Job live | Process | Note |
| --- | --- | --- | --- |
| Safari | yes | `MobileSafari` x2 | no WebKit helper service (§3.8) |
| App Store | yes | running | - |
| Wallet (`Passbook`) | yes | running | - |
| Maps | yes | running | last map crash 12-19 (§3.5) |
| Calendar | yes | running | - |
| Weather | yes | running + widget | last crash 12-19 (§3.5) |
| Stocks, Podcasts, Books, Voice Memos, Compass, Health, Journal | yes | running | - |
| Mail, Messages, Notes, Reminders, Shortcuts, Siri, Fitness, Freeform | no | - | no job; Notes/Messages have data elsewhere (§3.7) |
| Sileo, TrollStoreLite, irisin, iGhostVT, RootHide, Discord, TikTok, CapCut, Games, Google One, KGVN, Ame, notes.3u | yes | running (most) | Discord crashes in ElleKit (§3.2 of `ROUND10_DISCORD_ELLEKIT.md`) |
| Filza | not installed | - | no bundle on disk |

`WidgetRenderer-Default`/`-Activities`, `WeatherWidget`, `StocksWidget`, `GeneralMapsWidget`,
`CalendarWidgetExtension`, `HealthCycleTrackingWidget`, `NewsToday2`, `PhotosReliveWidget` are
all running, which is why the 12-19 widget crash storm is not reproducing now.

---

## 7. Not verified

- Interactive behaviour of any app: none was launched, so "no crash report" is absence of
  evidence, not proof the app works.
- Whether Safari can spawn its WebKit helpers on demand (§3.8).
- The exact instruction in `libsystem_trace` `_os_log_preferences_refresh+56` (§3.4): the
  binary is only inside the device's dyld shared cache and was not extracted today.
- Whether the `Weather` `FrameGraphBuilder` register dump shares the `map_shared_pair` cause
  (§3.5).
- Whether the `Runner` dealloc crash is an app bug, a 27-userland `UIFoundation`/`UIKitCore`
  ABI mismatch, or a hook interaction (§3.2).
- Kernel-side cause of the `os_channel` storm: the kernel frame is unsymbolicated in `.ips`.
- Preferences watchdog stackshots were not re-measured live (Preferences was not running).
- `SiriSearchFeedback` cadence: 25 reports, 2 new since Round 9 (12-21 19:40, 21:13), no boot
  uuid; `parsecd` metadata only, not a crash.
- Cellular, SEP-backed services, Face ID: out of scope.

---

## 8. Commands

| Command | Result |
| --- | --- |
| `tools/sshdev 'sysctl -n kern.boottime kern.bootsessionuuid kern.version hw.model'` | boot 21:23:47, `92414F83...`, `Darwin 24.6.0 ... PATCHED_ARM64_T8020`, `D331pAP` |
| `tools/sshdev 'for d in <report dirs>; do /bin/ls -1 $d | wc -l; done'` | 708 / 81 / 0 / 2 |
| `tools/sshdev 'tar cf - -C <dir> .'` (read-only pull) | 18.5 MB of reports, parsed on host, working copy deleted |
| `tools/sshdev 'launchctl print user/501'` | 43 `UIKitApplication` jobs |
| `tools/sshdev 'launchctl print user/501/com.apple.SpringBoard'` | `runs = 4`, `Killed: 9` |
| `tools/sshdev 'find /rootfs/Applications -maxdepth 1 -name "*.app" -exec /bin/echo {} \;'` (x10) | exit 0, no crash |
| `tools/sshdev 'ls -1 /private/var/mobile/Library'` vs GNU `ls` | 168 vs 11 entries (§2) |
| `tools/sshdev 'ls -di /private/var/mobile/Library/SMS'` vs GNU `ls -di /rootfs/...` | inode `26575` both |

---

`ISSUES`: 1 new app crash (`Runner`), 2 `SpringBoard` aborts this boot, the `find` crash
recurring with its cause narrowed to the fork/pre-exec locale path, and the historical
`os_channel` storm re-clustered. No `csstore`, container or Messages finding is a P1.

Next: capture `w2` and the property id at the `CMWakeGesturePhone.mm:591` assert on one
occurrence; that is the smallest measurement that turns the recurring `SpringBoard` abort
into a fix.
