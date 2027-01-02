# Round 8: proactive daemon and log hunt on the hybrid device

Read-only hunt for defects not already on the known list (Photos black
thumbnails, wallpaper picker, Photos Hidden auth, iCleaner, Apple Music
lossless, Measure, Discord). Device: iPhone XS Max (`iPhone11,6`, T8020),
hybrid iOS 27 userland on an 18.7.12 base, reached over read-only SSH.
No serial, UDID, ECID, hostname or ticket is recorded here.

Known-good paths were not re-tested: camera/Photos zoom, filters and video,
thumbnail scrolling, Weather, graphics, Files, screen recording, `su`,
RootHide Patcher.

## Method

Read-only commands over the device shell: `launchctl list`, `launchctl print
system`, `launchctl print user/501`, `launchctl print system/<job>`, `ps aux`,
`mount`, `df -h`, `sysctl kern.bootargs kern.boottime`, `dmesg`, `dpkg -C`,
`dpkg -l`, `plutil`, plus `find`/`ls`/`tail` over the crash and log directories.
No job was booted out, kicked, or killed. Nothing was written to an Apple
system path.

Crash reports are not in the default CrashReporter directory on this device.
They live under the osanalytics shared group:

```text
/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.osanalytics/DiagnosticReports
```

665 reports were copied to the host and parsed (`.ips` = one JSON header line
plus a JSON body): 664 parsed, 129 distinct processes, 16 distinct boots
(2026-12-16 to 2026-12-20). The one unparsed entry is a `Retired` directory.

Note on paths: the SSH session starts at `/private/var/root`, and `/` is the
RootHide overlay, so real data paths must be addressed as `/private/var/...`.
`/rootfs/...` works for reads from the host's default cwd but not after `cd`
into a `chdir`-denied directory.

## Aggregate triage table

Reports per process, across all boots. `boots` is how many distinct boots
produced them, so a high count with `boots = 1` is one bad boot, not a
permanent defect.

| process | reports | boots | dominant kind | first -> last |
| --- | --- | --- | --- | --- |
| `GSSCred` | 29 | 1 | trap at `os_log_set_client_type` | 2026-12-19 -> 2026-12-20 |
| `locationd` | 26 | 4 | SIGBUS x17, trap x7 | 2026-12-19 -> 2026-12-19 |
| `replicatord` | 25 | 2 | abort x16, os_channel x9 | 2026-12-19 -> 2026-12-19 |
| `WeatherPoster` | 23 | 1 | jetsam/kill x23 | 2026-12-19 -> 2026-12-19 |
| `chronod` | 21 | 6 | abort x21 | 2026-12-19 -> 2026-12-20 |
| `WeatherWidget` | 20 | 1 | os_channel x20 | 2026-12-19 -> 2026-12-19 |
| `networkserviceproxy` | 19 | 1 | os_channel x19 | 2026-12-19 -> 2026-12-19 |
| `bluetoothd` | 18 | 1 | os_channel x18 | 2026-12-19 -> 2026-12-19 |
| `cameracaptured` | 18 | 1 | abort x18 | 2026-12-20 -> 2026-12-20 |
| `cvmtl_one` | 18 | 1 | abort x18 | 2026-12-19 -> 2026-12-19 |
| `identityservicesd` | 18 | 1 | os_channel x18 | 2026-12-19 -> 2026-12-19 |
| `remoted` | 18 | 1 | os_channel x18 | 2026-12-19 -> 2026-12-19 |
| `backboardd` | 17 | 1 | SIGSEGV in AGXMetalA12 shader warmup | 2026-12-19 -> 2026-12-19 |
| `fileproviderd` | 17 | 1 | abort in `FPPerformWithPersona` | 2026-12-17 -> 2026-12-17 |
| `passd` | 17 | 2 | SIGSEGV x16, os_channel x1 | 2026-12-16 -> 2026-12-19 |
| `Discord` | 14 | 3 | abort x10 (libellekit `hook`), segv x2 | 2026-12-19 -> 2026-12-20 |
| `contextstored` | 14 | 1 | abort in `query_displays()` | 2026-12-19 -> 2026-12-19 |
| `intelligenceflowd` | 14 | 1 | os_channel x14 | 2026-12-19 -> 2026-12-19 |
| `geod` | 13 | 1 | os_channel x13 | 2026-12-19 -> 2026-12-19 |
| `mDNSResponder` | 13 | 1 | os_channel x13 | 2026-12-19 -> 2026-12-19 |
| `usermanagerd` | 13 | 1 | trap | 2026-12-18 -> 2026-12-18 |
| `apsd` | 12 | 1 | os_channel x12 | 2026-12-19 -> 2026-12-19 |
| `MTLCompilerService` | 11 | 1 | SIGSEGV in AGXCompilerCoreG9G12 | 2026-12-19 -> 2026-12-19 |
| `Sileo` | 11 | 3 | abort x9, jetsam x2 | 2026-12-18 -> 2026-12-20 |
| `cloudd` | 11 | 1 | os_channel x11 | 2026-12-19 -> 2026-12-19 |
| `Patcher` | 10 | 1 | abort in dyld prepare | 2026-12-19 -> 2026-12-19 |
| `PosterBoard` | 10 | 2 | abort x7, trap x3 | 2026-12-16 -> 2026-12-19 |
| `BrowserEngineKit.Intermediary` | 9 | 2 | trap | 2026-12-17 -> 2026-12-18 |
| `coreauthd` | 9 | 3 | segv x8, abort x1 | 2026-12-16 -> 2026-12-19 |
| `terminusd` | 9 | 3 | trap | 2026-12-19 -> 2026-12-19 |
| `Measure` | 8 | 2 | abort in ARKitCore | 2026-12-19 -> 2026-12-20 |
| `Preferences` | 8 | 3 | jetsam x5, abort x2 | 2026-12-19 -> 2026-12-19 |
| `mediaanalysisd` | 6 | 2 | abort in Metal | 2026-12-19 -> 2026-12-19 |
| `Files` | 5 | 2 | trap x3, jetsam x2 | 2026-12-17 -> 2026-12-19 |
| `Setup` | 4 | 1 | SIGKILL: recursive os_unfair_lock in `l8cdp.dylib` | 2026-12-17 -> 2026-12-17 |
| `Weather` | 4 | 2 | os_channel x2, abort x2 | 2026-12-19 -> 2026-12-19 |
| `SpringBoard` | 3 | 2 | segv x1, abort x1 | 2026-12-19 -> 2026-12-19 |

68 further processes produced exactly one report each, mostly probes and
one-shot helpers. They are kept in the raw set but not listed.

`Measure` and `Discord` are on the known list and are not treated as new.

## Per-boot clustering

| boot | reports | note |
| --- | --- | --- |
| `B8D613A6` | 247 | the `os_channel` storm: 215 of the 247 |
| `65FCF9C4` | 92 | graphics/Metal aborts around 09:52-10:15 |
| `3C4FA575` | 84 | GSSCred and Metal compiler aborts |
| `B3378967` | 71 | probe-heavy boot |
| `8777AE7D` (current) | 38 | cameracaptured x18, Discord x10, Measure x6, chronod, audiomxd, Sileo, sudo |

The current boot has no `os_channel` reports at all, so that failure mode is
not currently reproducing.

## Candidates

### 1. `l8cdp.dylib` traps libobjc into a recursive lock, hard-killing `Setup` (4 reports)

Evidence: `Setup-2026-12-17-10*.ips`, boot `4A38E4FE`, all four identical:

```text
exception: EXC_BREAKPOINT / SIGKILL, codes 0x1, 0x217d3c2c4
asi: "BUG IN CLIENT OF LIBPLATFORM: Trying to recursively lock an os_unfair_lock", Abort Cause 259
#0 libsystem_platform _os_unfair_lock_recursive_abort
#1 libsystem_platform _os_unfair_lock_lock_slow
#2 libobjc lookUpImpOrForward
#3 libobjc _objc_msgSend_uncached
#4 l8cdp.dylib+17292 on_image_loaded
#5 libobjc map_images_nolock
#7 dyld4::RuntimeState::notifyLoad ...
#10 dyld dlopen_from
#11 Setup main
```

Root cause hypothesis: `device/cdpfix/l8cdp.m:284` `on_image_loaded` runs
inside `map_images_nolock` with the objc runtime lock held. It calls
`is_target_image(header)` first (pure C, fine), then `atomic_load` (fine), then
`dispatch_async_f` (fine), but the frame shows an ObjC message send happening
inside the callback. `on_image_loaded` and `is_target_image` are deliberately
plain C, so the send most likely comes from the call site's surrounding
context or from an ObjC construct that survived into the callback body in this
build. Either way the rule the file's own comment states ("never calls into
libobjc while the runtime lock is held") is being violated in the shipped
dylib. `Setup` is in the `l8cdp.plist` Filter, so this fires during Apple ID
setup, and the kill is a hard SIGKILL of the Setup UI.

How to prove: run `Setup` with the marker enabled and l8cdp loaded and confirm
the same stack; then disassemble `l8cdp.dylib+17292` (both slices) to see
which `objc_msgSend` is in the callback's body. A cheaper check is a host test
that calls the callback with the runtime lock held.

Owning subsystem: `device/cdpfix/`. `device/localauthfix/l8localauth.m:1977`,
`device/filesfix/l8files.m:1854`, `device/personafix/l8persona.m:328` and
`device/lsrebuildfix/l8lsrebuild.m:594` use the same callback shape and should
be reviewed with the same rule.

### 2. `os_channel_init_ring` trap across ~30 unrelated daemons (215 reports, one boot)

Evidence: 179 reports at code `0x23cf9e6e4` and 36 at `0x23cf9e6c0`, all on boot
`B8D613A6`, all with:

```text
#0 libsystem_kernel os_channel_init_ring
#1 libsystem_kernel os_channel_create_extended
#2 Network nw_channel_create_with_attributes
#3 Network nw_endpoint_flow_attach_channel_protocol / nw_ip_channel_inbox ...
asi: {"libsystem_kernel.dylib": ["Metadata subtype unknown", "Abort Cause 1"]}
```

Affected: `WeatherWidget`, `networkserviceproxy`, `bluetoothd`,
`identityservicesd`, `remoted`, `intelligenceflowd`, `geod`, `mDNSResponder`,
`apsd`, `cloudd`, `passd`, `replicatord`, `akd`, `parsecd` and others.

Root cause hypothesis: the os_channel kernel interface and the userland
`Network.framework`/`libsystem_kernel` expect different ring metadata ABI, so
`os_channel_init_ring` hits a guard and traps. That fits a hybrid transplant
where the kernel is the 18.7.12 base while the userland network stack is iOS
27. The `Metadata subtype unknown` string is the kernel refusing a subtype it
does not know.

How to prove: check whether `os_channel_init_ring`'s guard depends on a
metadata version field, compare the base kernel's `os_channel` support against
the transplanted `Network.framework`/`libsystem_kernel`, and reproduce by
opening any NWListener on a fresh boot.

Owning subsystem: hybrid kernel/userland compatibility. See
`docs/research/IOS27_A12_KERNEL_USERLAND_GAPS.md` and `device/hybrid27fix/`.

### 3. `cameracaptured` aborts on every camera session start (18 reports, today)

Evidence: `cameracaptured-2026-12-20-*.ips`, all `EXC_CRASH/SIGABRT`,
`abort() called`, faulting stack and `lastExceptionBacktrace` both through:

```text
BWStreamingCVAFilterRenderer prepareForRenderingWithParameters:inputVideoFormat:inputMediaPropertiesByAttachedMediaKey:
BWRenderList prepareWithParameters:forInputVideoFormat:...
BWGraph start: / captureSession_startGraph
```

The job currently shows status `-6` (`launchctl list`: `2613 -6
com.apple.cameracaptured`) and is respawning.

Root cause hypothesis: the CVA filter renderer throws an ObjC exception
during graph preparation. This is the still-reproducing sibling of the
known Measure/ARKit failure: both are vision/AI pipelines that need
hardware or Metal features the A12 hybrid stack does not provide. Camera
capture itself works (known good), so this is the filter path, not capture.

How to prove: open the Camera app and a third-party camera app that uses a
filter, then check for a new `.ips`; the exception name is in the
`lastExceptionBacktrace` but the reason string was not captured in these
reports, so a live `l8`-enabled run with stderr attached is the smallest
discriminating test.

Owning subsystem: graphics/vision shims (`device/hybrid27fix/`,
`docs/research/IOS27_A12_SEP_GFX_JB_COMPAT.md`).

### 4. `+[CADisplay displays]` abort in `chronod`, `contextstored`, `replicatord`

Evidence: `chronod-2026-12-20-084738.ips` (current boot):

```text
asi: abort() called
#3 QuartzCore query_displays()
#4 QuartzCore ensure_displays()
#5 QuartzCore +[CADisplay displays]
#6 UIKitCore -[_UIScreenInitialDisplayConfigurationLoader initialDisplayContext]
#7 UIKitCore +[UIScreen initialize]
```

`contextstored` (14x) and `replicatord` (16x) abort at the same
`query_displays()` frame on other boots. 21 chronod reports span 6 boots, so
this recurs.

Root cause hypothesis: `query_displays()` aborts when a display-server
connection cannot be established from a non-UI process, which points at the
WindowServer/Metal bring-up gap also visible in `backboardd` (SIGSEGV in
`AGXMetalA12` during `CA::OGL::MetalContext::warmup_shaders`) and
`MTLCompilerService` (SIGSEGV in `AGXCompilerCoreG9G12`). Same family as
candidate 3 but a different trigger and owner.

How to prove: check whether the abort is an assert on a NULL display list;
run `chronod` under an attached debugger or with `--noLevelInfo` oslog
output and capture the assert string.

Owning subsystem: QuartzCore/UIKit shims in `device/hybrid27fix/`.

### 5. `jbboot` dpkg hooks run without the jbroot PATH, so tweak signing is skipped

Evidence: `/private/var/mobile/jbboot.log`, boot of 2026-12-20 08:47:

```text
roothide-fixlinks: line 10: dirname: command not found
roothide-fixlinks: must be invoked from <jbroot>/usr/libexec/liter8/roothide-fixlinks (got /)
tweaksign: line 63: dirname: command not found
liter8 tweaksign: ldid not found in /usr/bin:/bin:/usr/sbin:/sbin:/usr/bin:/bin:/var/jb/usr/bin:/var/jb/bin; nothing checked or re-signed (apt install ldid)
l8boot: roothide-fixlinks exited with status 1 (non-fatal)
```

`dirname` and `ldid` both exist on this device (`/usr/bin/ldid`,
`<jbroot>/usr/bin/dirname`), just not in the PATH the hook inherits. In
RootHide mode the real tools live under the `.jbroot-...` directory, and the
hook's PATH is the plain system one.

Consequence: TweakInject dylibs were not re-signed this boot. `tweaksign.sh`'s
own header says an unsigned/`flags=0x0` dylib is silently discarded by ElleKit,
so affected tweaks fail to load with no visible error. That is a plausible
contributor to any "tweak silently does nothing" report.

Root cause hypothesis: the dpkg `post-invoke` hook inherits dpkg's environment,
which does not include the jbroot bin directories, and both scripts require
`dirname` before they can locate their own install root.

How to prove: run `<jbroot>/usr/libexec/liter8/roothide-fixlinks` and
`tweaksign --list` under `env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin` and
compare with the same commands under an interactive root PATH.

Owning subsystem: `device/finalize.sh` (hook install) and `device/tweaksign/`.

### 6. Lower-ranked: `sudo` aborts on the current boot

`sudo-2026-12-20-151535.ips`: `EXC_CRASH/SIGABRT`, `Abort trap: 6`,
`#1 sudo+108872 main`, lived 103 ms, parent `sh` in coalition `com.dropbear`.
`sudo -V` works and `sudo -n true` returns 0 in the current session, so the
aborting invocation is unknown. Needs a reproducer, not yet a finding.

### 7. Lower-ranked: `oslog` is shipped in a form dyld refuses to exec

`/var/mobile/oslog` (the binary `tools/logdev` streams) is a valid arm64e
Mach-O with `LC_LOAD_DYLINKER /usr/lib/dyld`, but every invocation fails with
`sh: ...: No such file or directory` (127), including a copy in a different
directory. `--help` printed once at 15:22 and then stopped working, which
matches a file replaced or re-signed after that. Unified log streaming on the
device is therefore unavailable until it is rebuilt. This limits the evidence
in this round to crash reports, `dmesg` and on-disk logs.

## Checked and clean

- `mount` / `df`: no missing expected filesystem; `/private/var`,
  `/private/preboot`, `/private/xarts`, baseband data and hardware all present.
- No kernel panic files, and no panic in `dmesg`. Boot args are
  `-v debug=0x2014e launchd_unsecure_cache=1 wdt=-1`.
- 667 launchd plists scanned: every absolute `Program` path exists.
- `dpkg -C`: only missing-md5sums warnings for virtual/`firmware` packages.
  `com.roothide.manager` and `org.coolstar.sileo` are `hold ok installed`, not
  half-configured.
- `launchctl list`: 401 jobs at status 0. The 328 jobs at `-9` are jetsam
  idle exits (`last exit reason = JETSAM_REASON_MEMORY_*_EXIT`), not crashes.
  Non-zero real ones: `gpsd` 255, `audiomxd` -6, `cameracaptured` -6,
  `chronod` -6, `webinspectord` 1, `us.diatr.shshd` 1.
- `gpsd` exits 255 while running (78 runs). Its stdout was captured to a file
  that never appeared, and the exit is not accompanied by a crash report. Not
  enough evidence to call a defect.
- `com.jbboot`, `com.dropbear`, `com.liter8.ddi-services`: running, one run
  each, never exited. `jbboot.log` shows roothide-fixlinks, tweaksign and the
  `com.apple.atrun.plist` bootstrap error (`status 119`, service disabled) as
  the only failures, all treated as non-fatal by the boot script.

## Not verified

- No unified log: `oslog` cannot exec (item 7). Root causes for candidates 2-4
  therefore rest on crash backtraces, not on log lines.
- The `Setup` crash needs a live repro to confirm the exact `objc_msgSend` in
  the callback (candidate 1).
- The 215 `os_channel` reports all come from one boot. Whether the storm is
  fixed now or merely not reproducing is unknown.
- Disassembly of `l8cdp.dylib+17292` was not done in this round; it is the
  next cheapest step for candidate 1.
