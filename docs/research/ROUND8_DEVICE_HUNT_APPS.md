# Round 8: proactive hunt across user-facing apps and subsystems

Date: 2026-12-20
Target: `iPhone XS Max` (`D331pAP`, A12 `T8020`), iOS 27 userland on the `18.7.12` (`22H390`) base,
RootHide `.jbroot-<16HEX>`, read-only root SSH (`tools/sshdev`).
Scope: read-only live investigation. No device writes, no daemon restarts, no code changes.

Known issues excluded from the "new" column: Photos/wallpaper black thumbnails,
Photos Hidden / Recently Deleted with no auth prompt, iCleaner instant crash,
Apple Music lossless stuck, Measure broken, Discord crash.
Known working: camera/Photos zoom+filters+video, thumbnails scrolling, Weather,
graphics, Files, screen recording, `su`, RootHide Patcher.

---

## 1. Summary

Six candidates, ranked. A and B are the same underlying defect seen from two
directions: this boot has **two disagreeing path views**, and the jailbreak view
is missing most of `/private/var/mobile`.

| # | Sev | Candidate | Subsystem |
| --- | --- | --- | --- |
| A | P1 | `/private/var/mobile` resolves to the jbroot skeleton (10 `Library` entries) instead of the real Data volume (169) for jbroot-translated processes | path redirection / `libiosexec` + `libroothide` |
| B | P1 | Probe-then-open race: `[ -e ]`/`access` say a path exists while `open`/`stat`/`ls` return `ENOENT` (and the reverse) | hybrid rootfs vnode visibility |
| C | P2 | GNU `ls` / `stat` / `find` disagree with BSD `ls` / `test` on the same path; `/usr/bin/<tool>` cannot exec while `<jbroot>/usr/bin/<tool>` can | bootstrap `PATH` + `@loader_path/.jbroot` |
| D | P2 | Key material in `/private/var/keybags/` is world-readable (`0644`): `liter8_slot0.kb`, `liter8_system.kb`, `usersession.kb` | provisioning scripts / `usermanagerfix` |
| E | P2 | `nexusd` has never run (`runs = 0`) and `/dev` has no `nexus*` node, so any flow needing a nexus provider must fail in `_os_channel_init_ring` | Skywalk userland/kernel interface (supports the known trap storm) |
| F | P3 | `SiriSearchFeedback` crash reports every ~11 minutes (`344` B each), unanalysed | Siri / search feedback |

Nothing new was found for Safari, Notifications, Messages, Widgets or Keychain
daemon health; see §3 for what was measured and §4 for what could not be proven.

---

## 2. Candidates

### A. [P1] `/private/var/mobile` is the jbroot skeleton, not the Data volume

Evidence (all read-only):

```text
readlink -f /private/var
  -> /rootfs/private/var/mobile/Containers/Shared/AppGroup/.jbroot-<16HEX>/var
ls -ldi /private/var/mobile/Library          # inode 383315, 11 entries
ls -ldi /rootfs/private/var/mobile/Library   # inode 18255,  169 entries
/bin/ls /private/var/mobile/Library          # 168 entries (real tree)
ls /private/var/mobile/Library               # 10 entries (GNU ls, libiosexec)
```

The jbroot `var/mobile/Library` holds only what RootHide itself needs
(`Preferences` with `com.liter8.passcode.db` and `RootHideConfig.plist`,
`Caches` with `Sileo`/`irisin`/`Inspector` caches, `Saved Application State`,
`SplashBoard`, `pkgmirror`). `Preferences` there has 3 files; the real one has 602.

Consequences measured:
- `/private/var/mobile/Library/SMS/sms.db` is stat-able and `7,999,488` bytes,
  but `open()` returns `ENOENT` from this view, so it cannot be read.
- Every path a tweak resolves through the jailbreak view for a preference,
  database or cache under `/var/mobile/Library/...` can miss the real file.
- The crash-report directory that actually collects reports
  (`systemgroup.com.apple.osanalytics/DiagnosticReports`, 672 files) is only
  reachable through the real tree, not through the jbroot view.

Root cause hypothesis: `<JBROOT>/var` (the AppGroup `var`) is a partial mirror of
the Data volume `var`, and `libroothide`/`libiosexec` resolves `/private/var`
into it. Anything not mirrored is invisible to translated processes while
`/rootfs`-prefixed access still reaches the real tree.

How to prove: compare `readlink /private/var` inside a launchd-spawned process
with the value in a `dropbear` child. Indirect evidence already says the
symlink is not global: SpringBoard/usernotificationsd keep writing to the real
tree (`BulletinBoard/VersionedSectionInfo.plist`, Dec 20 08:58 on
`/rootfs/private/var/...`), so daemons are not redirected the same way the
shell is.

Owning subsystem: bootstrap path redirection (`device/install_bootstrap.sh`,
`updatelinks.sh` generation, `libroothide`/`libiosexec` configuration).

### B. [P1] Probe-then-open disagreement on the same path

Evidence, one shell, same binaries:

| Path | `[ -e ]` | `stat` | `ls` (BSD) | `open`/`cat` |
| --- | --- | --- | --- | --- |
| `/System/Library/Frameworks/UIKit.framework` | yes | FAIL | FAIL | FAIL |
| `/rootfs` | no | ok | ok | n/a (`cd` fails) |
| `/Applications/MobileSMS.app` | yes | FAIL | ok | FAIL (`Info.plist`) |
| `/usr/lib/libobjc.A.dylib` | no | FAIL | - | FAIL |
| `/private/var/mobile/Library/Preferences/com.apple.SpringBoard.plist` | - | FAIL | - | FAIL |

So a process can pass an existence or `access()` check and then fail to open the
very same path, which is the classic probe-then-load failure mode. This is the
same class as `Patcher`'s dyld abort (`Library not loaded:
@loader_path/.jbroot/usr/lib/libroothide.dylib`, 10 reports on Dec 19, already
tracked in the Round 7 performance audit) and it is not app-specific.

Root cause hypothesis: name lookup for the hybrid System volume is served from
the overlay name cache for some syscalls (`lookup`/`access`) and from the
underlying 18.7.12 mount for others (`open`, `getattrlist`), so the two
disagree for paths that exist only on one side.

How to prove: for one path, print the result of `access()`, `stat()`,
`open(O_RDONLY)` and `getattrlist()` from a single small probe binary; repeat
with the path given as `/System/...` and as `/rootfs/System/...`. If `access`
succeeds where `open` fails, the fix is at the vnode/mount layer, not in dyld.

Owning subsystem: hybrid rootfs mount/compat layer (`device/hybrid27fix/`,
kernel mount patches in `Sources/Liter8Core/...` resolvers).

### C. [P2] Two `ls` implementations, two answers; `/usr/bin/<tool>` does not exec

Evidence:

```text
/usr/bin/ls --version   -> GNU coreutils 9.5        (jbroot usr/bin)
/bin/ls                -> BSD ls
ls /System/Library/Frameworks | wc -l   -> 1 error line      (GNU)
/bin/ls /System/Library/Frameworks | wc -l -> 319            (BSD)
ls /private/var/mobile/Library | wc -l  -> 10                (GNU, jbroot view)
/bin/ls /private/var/mobile/Library | wc -l -> 168           (BSD, real tree)
/usr/bin/cat --help     -> rc 127 (No such file or directory)
<JBROOT>/usr/bin/cat   -> rc 0
/usr/bin/plutil        -> rc 127;  <JBROOT>/usr/bin/plutil -> rc 1 (works)
```

`/usr/bin/dyld` is absent; `dyld` exists only at `<JBROOT>/usr/lib/dyld`. Every
GNU tool links `@loader_path/.jbroot` + `libiosexec`, so it resolves dyld only
when invoked through its real `<JBROOT>/...` path.

Root cause hypothesis: the `.jbroot` symlinks next to the binaries exist for
`/usr/lib`, `/usr/bin`, `/bin`, `/sbin`, `/usr/sbin` but the `PATH` entry the
shell gets is the jbroot-resolved `/usr/bin` whose `dyld` lookup lands outside
the AppGroup, and `libiosexec` then path-translates differently from the kernel.

How to prove: `PATH=<JBROOT>/usr/bin:/usr/bin /usr/bin/ls /` and compare with
`ls /`. Consequence for the operator: any on-device diagnostic written with GNU
tools reports the wrong tree.

Owning subsystem: bootstrap packaging (`device/install_bootstrap.sh`,
`updatelinks.sh`), not a firmware resolver.

### D. [P2] World-readable keybags

```text
/private/var/keybags  drwx------ root wheel
  -rw-r--r--  liter8_slot0.kb     1332  Dec 17 01:29
  -rw-r--r--  liter8_system.kb    1332  Dec 17 01:15
  -rw-r--r--  usersession.kb      1058  Dec 20 19:27  (rewritten live)
  -rw-------  persona.kb         1037  Dec 18 12:40
```

`persona.kb` is written `0600 root:root` by
`device/usermanagerfix/l8usermanager.m:439` (`fchmod` + `fchown` in the atomic
write), so the `0644` files come from a different writer. They are readable by
every `mobile` process, which defeats the point of the keybag directory being
`0700`. `liter8_slot0.kb` was already observed as `0644` in
`docs/research/ROUND8_PHOTOS_AUTH.md:35` but was never filed as a defect.

How to prove: `sudo -u mobile /bin/ls -l /private/var/keybags` then read a byte
of one file as `mobile`; then find the writer with `fs_usage -w -f filesys sudo`
during a provisioning run.

Owning subsystem: whatever stages the files (SSHRD/`provision` side; grep shows
no repo writer besides `usermanagerfix`), plus `usermanagerfix` if it adopts them.

### E. [P2] `nexusd` never runs, no nexus nodes exist

```text
launchctl print system/com.apple.nexusd  -> state = not running, runs = 0
                                          last exit code = (never exited)
ls /dev | grep nexus                     -> nothing (105 device nodes)
/rootfs/usr/libexec/nexusd                -> present (80,464 B)
kern.skywalk.flowswitch.*                 -> present and populated
```

`_os_channel_init_ring` traps are the dominant crash class in the collected
reports (215+ reports across ~30 daemons: `WeatherWidget` 20,
`networkserviceproxy` 19, `remoted` 18, `identityservicesd` 18, `bluetoothd` 18,
`geod` 13, `apsd` 12, `cloudd` 11 ...). `nexusd` is the provider that mints the
nexus channels, and it has never started on this boot, so a flow that needs a
nexus-backed provider cannot succeed.

Root cause hypothesis: kernel Skywalk is the `22H390` base while the userland
`Network`/`libsystem_kernel` is iOS 27, so the ring metadata ABI mismatches and
`nexusd` itself cannot come up. This supports, rather than duplicates, the Round
7 "os_channel_init_ring trap storm" entry; the new datum is `nexusd runs = 0`.

How to prove: after the next kernelcache rebuild, check
`launchctl print system/com.apple.nexusd` for `runs >= 1` and `/dev` for
`nexus*` nodes, then re-open a `NWConnection`.

Owning subsystem: Skywalk/network resolvers (`KernelHybridSkywalk*`).

### F. [P3] `SiriSearchFeedback` every ~11 minutes

```text
/private/var/mobile/Library/Logs/CrashReporter/SiriSearchFeedback-*.ips
  15:27 16:56 17:07 17:18 17:31 17:32 17:38 17:46 18:22   (344 B each)
```

Repeated writes mean something is failing on a timer, but the reports are
metadata-only and the impact is not established. Not a user-visible defect yet.

How to prove: read one report's `termination`/`exception`, then reproduce with
`oslog` filtered on the reporting process (blocked: `oslog` does not exec on
this device, see §4).

Owning subsystem: unknown; likely Siri/search feedback, not firmware patching.

---

## 3. Checked and clean (per requested subsystem)

| Subsystem | Measurement | Result |
| --- | --- | --- |
| Safari / WebKit | `MobileSafari` and `SafariViewService` registered as `UIKitApplication` jobs; `Safari.SafeBrowsing.Service` up `7h31m`; Safari data container `277 MB` with `Library/Safari`, `Library/WebKit`, saved state | Daemons healthy. `MobileSafari-2026-12-19-133138` is the known `os_channel_init_ring` trap, not a Safari-specific bug |
| WebKit content process | No `WebContent`/`Networking`/`GPUProcess` running; `WebKit.framework` and its `XPCServices` reachable by `[ -e ]` | Idle: no content process is expected without a browsing session; unverified interactively |
| Notifications | `usernotificationsd` running (4 jetsam-idle restarts), `apsd` up since boot (`runs = 1`), 140 per-app settings dirs, `BulletinBoard/VersionedSectionInfo.plist` `81 KB` updated 08:58 today | Healthy, no defect found |
| Messages | `imagent` (pid 47797, `runs = 7`), `IMDPersistenceAgent` (47801, `runs = 8`), both last exited by jetsam; `MessagesBlastDoorService` up; `sms.db` `7.6 MB` + `2.7 MB` WAL, mtime today; `identityservicesd` up since boot | Daemons healthy. `MobileSMS` has no `UIKitApplication` job and no `applicationState.db` row (only `com.apple.mobilesms.compose`) - weak signal, not proven |
| Spotlight | `searchd` (47555) and `hybridsearchd` (51141) running; `CoreSpotlight` index `43 MB`, dirs touched today 16:43; `com.apple.Spotlight.plist` has only `startTime` | Indexing active. No `mds`/`mdworker` binary exists anywhere in the hybrid userland or base - see §4 |
| Widgets | `chronod` (272) up, one boot-time `query_displays()` abort today at 08:47 then stable; `WidgetRenderer_Activities` (20375) up; `chrono.sql` passes `integrity_check`, 97 descriptors, 12 widget metadata rows, 5 host configs | Healthy after boot. The 21 `chronod` reports are the known display/`os_channel` classes |
| Keychain | `securityd` up since boot (`runs = 1`), `keybagd` running (jetsam restarts only); `keychain-2.db` `18.6 MB`, `pragma integrity_check` = ok, 958 `genp`, 313 `inet`, 60 `keys`, 4 `cert` | Healthy; the only keychain issue is candidate D (file modes) |
| Filesystem health | `/` read-only sealed, `/private/var` rw, `/private/preboot`, `/private/xarts`, `/private/var/hardware` present; 185 GB free (11% used); no kernel panic in `dmesg`, no panic files | Healthy. The inconsistencies are the path-view ones (A, B, C) |

Crash report histogram in `systemgroup.com.apple.osanalytics/DiagnosticReports`
(672 files): `2026-12-16` 36, `12-17` 34, `12-18` 29, `12-19` 524, `12-20` 48.
Today's non-probe set is `Discord` 11, `Measure` 5, `cameracaptured` 18,
`GSSCred` 3, `Sileo` 2, `chronod` 1, `audiomxd` 1, `sudo` 1 - all of them
already known or already recorded in this round's daemon hunt.

Two additional data points on known root causes (not new bugs):
- `GSSCred`'s trap site is `libsystem_trace: os_log_set_client_type` called from
  `GSSCred+0xfacc` at startup, i.e. a 27-vs-base `libsystem_trace` ABI mismatch
  rather than a GSS bug.
- `audiomxd` (08:55) and `SpringBoard` (Dec 19) abort in the same
  `CoreMotion` `__assert_rtn` (`CMWakeGesturePhone.mm:591`) path, so that assert
  affects several processes, not just SpringBoard.

---

## 4. Not verified

- Interactive Safari, WebKit media/WebGL, Messages send/receive, notification
  delivery, widget refresh, and keychain prompts: all need UI interaction or
  hardware input, which read-only SSH cannot drive.
- `oslog` does not exec on the device (known: Round 8 daemon hunt §7), so no
  unified-log evidence was available; crash reports, `dmesg`, `launchctl`,
  `lskq`/`lsmp`, `stat`, `find` and on-disk databases were used instead.
- `mds`/`mdworker` and `Metadata.framework` are absent from both trees on this
  boot (`find` over `/rootfs` and the iOS 27 overlay returns nothing, and there
  is no `com.apple.mds*.plist`). Whether iOS 27 removed them or the transplant
  dropped them cannot be decided from the device alone; the `CoreSpotlight`
  index still updates, so no defect is claimed.
- Path-view divergence (A, B) was measured in a `dropbear` shell. Whether
  launchd-spawned daemons see the same mapping needs a probe launched by
  launchd, which would require a device write and was not done.
- Cellular, SEP-backed features and Face ID were out of scope (no SIM, known
  `ACM -3`).

---

## 5. Next actions (each needs explicit operator approval)

1. `access()`/`stat()`/`open()` matrix probe for candidate B (one binary, read-only).
2. `fs_usage -w -f filesys` during a provisioning run to find the `0644` keybag writer (D).
3. After the next kernelcache rebuild, re-check `nexusd runs` and `/dev/nexus*` (E).
