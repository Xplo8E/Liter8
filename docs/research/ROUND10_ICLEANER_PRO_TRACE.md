# Round 10: iCleaner launch/exit and dyld path-view root-cause trace

**Date:** 2026-12-21
**Repo:** Liter8, `main`, head `630ba94`
**Mode:** read-only on device. Nothing was re-signed, overwritten, killed or rebooted. No app file was modified. The only device writes were the shell's own throwaway `/tmp` probe files, removed in the same command.
**Device:** iPhone XS Max (`iPhone11,6`, board `d331pap`, A12 `T8020`), hybrid iOS 27 userland `24B156` on the `22H390` kernel (`Darwin 24.6.0`, `PATCHED_ARM64_T8020`, `2,105`-record plan built from `630ba94`), RootHide `.jbroot-<HEX>`. No serial, ECID, UDID, hostname or jbroot id is recorded here; the jbroot is written `.jbroot-<HEX>`.

Access was `tools/sshdev` (root shell over the USB SSH tunnel). `tools/logdev` was not needed: `oslog` on this build only accepts a **live** pid/name (`oslog --info -p iCleaner` → `No running process with id 0 was found`), so past app messages are not retrievable from it, and the launchd journal carries the spawn history instead.

---

## Verdicts

| Task | Verdict | One line |
| --- | --- | --- |
| 1. Bundle / codesign / launch history / `.ips` / dyld views | **done** | Bundle is `06755`, `flags=0x0`, no CMS; launchd log is the only history; no app `.ips`; the two dyld views are both real and point in opposite directions |
| 2. Live behaviour | **done (read-only)** | No relaunch: launching would run the app's own cleaning/root code. The hang and the `exit(1)` are pinned from the launchd journal instead |
| 3a. `ENOENT` on setuid binaries and the missing `/usr/lib/dyld` | **root cause found** | Two different `/usr` trees; the Apple dyld path exists only in the untranslated tree |
| 3b. iCleaner hang / `exit(1)` | **partly found** | Hang is a Background-running UIKit app, not a block. `exit(1)` is from one of iCleaner's own root or version checks; the exact one is not captured |
| 4. Long-term fix | **designed** | Fix the root layout, not `lhook`; give the app a JB-compatible root path without a setuid target |

---

## 1. Task 1: measured state

### 1.1 Bundle and executable

| Fact | Value | How |
| --- | --- | --- |
| Path | `/Applications/iCleaner.app/iCleaner` | `ls -la` |
| Mode | `-rwsr-sr-x root:wheel` (`06755`) | `ls -la` |
| Size / mtime | `2,323,536`, `Dec 21 10:20` | `ls -la` |
| SHA-256 | `80270d754fb6a141afda567085fcb3371cef4f29770ca13ccfb14b261b66f068` | `sha256sum`, and host copy `shasum -a 256` (same value) |
| `Info.plist` | `CFBundleIdentifier=com.ivanobilenchi.icleaner`, `CFBundleExecutable=iCleaner`, `CFBundleVersion=520` | `grep -a` on `Info.plist` |
| `ldid -h` | `Identifier=iCleaner`, `CodeDirectory v=20400`, `flags=0x0(none)`, `hashes=560+7`, `TeamIdentifier=not set` | `ldid -h` |
| Architecture | thin arm64 Mach-O (`setuid, setgid`), `NOUNDEFS`, `DYLDLINK`, `TWOLEVEL`, `PIE` | `file` |
| Entitlements | `platform-application`, `no-container`, `no-sandbox`, `container-required`, `container-manager`, `persona-mgmt`, `storage-exempt.heritable`, `storage.AppBundles`, `storage.AppDataContainers`, `disk-device-access`, `files.absolute-path.read-write`, `iokit-user-client-class`, `MobileContainerManager.allowed`, `tcc.allow` | `ldid -e` |
| `LC_LOAD_DYLINKER` | `/usr/lib/dyld` | `otool -l` on the host copy |
| `LC_ENCRYPTION_INFO_64` | `cryptid 0` (decrypted) | `otool -l` |
| Hard dependency on a JB library | `/usr/lib/libjailbreak.dylib` via `dlopen` | `otool -L`, disassembly |

`/Applications/iCleaner.app/.jbroot -> ../../.jbroot` exists and resolves to `/` (the real `/` is the merged root). Unlike `zsh`/`less`, the app has no adjacent `Info.plist` problem: its own bundle `Info.plist` is present.

### 1.2 Launch history (from `/rootfs/var/log/com.apple.xpc.launchd/`)

There is **no `/var/log/launchd.log`**, and `/var/log` on the Data volume only holds apt/irisin logs. The launchd journal lives at the real path `/rootfs/var/log/com.apple.xpc.launchd/launchd.log{,.1,.2}`; from the shell it is shadowed. Hit counts for `icleaner`: `56` in `launchd.log`, `28` in `launchd.log.1`, `0` in `launchd.log.2`.

| Run | Outcome | Evidence |
| --- | --- | --- |
| `[5d4c] [55371]` | ran `29,631,578 ms` (~8.2 h) as a background app, then `JETSAM_REASON_MEMORY_LONGIDLE_EXIT` | `launchd.log.1:22103` |
| `[7d90] [4870]` (21:36:26) | `exited due to exit(1), ran for 109 ms` | `launchd.log:15870` |
| second `exit(1)` run | `exited due to exit(1)` | `launchd.log` (2 `exit(1)` lines, 2 spawns) |
| `[e899]` | `job state = removed` | `launchd.log:13272` |

The jetsam exit is shared with ordinary apps in the same second (`Preview`, `podcasts`), so it is the OS reaping idle background apps, not an iCleaner-specific kill. **The app really does hang as a background process for hours and really does exit `1` in other runs.** No app `.ips` exists in `CrashReporter`, `Retired` or the launchd journal, and no `Failed to gain root` / `not meant to be run` message is recorded (the app's stderr is not captured by the journal).

### 1.3 The two `/usr` views (the core of task 3a)

Same path, two answers, depending on the **process**, not on the file:

```text
Apple /bin/ls -la /usr/lib/dyld     -> -rwxr-xr-x root wheel 1446480  /usr/lib/dyld
GNU  ls     -la /usr/lib/dyld       -> ls: cannot access '/usr/lib/dyld': No such file or directory
Apple /bin/ls /usr/bin/su           -> No such file or directory
GNU  ls     /usr/bin/su            -> -rwsr-xr-x root wheel 71520  /usr/bin/su
```

Directory identity confirms two distinct trees:

| Path | Inode (untranslated, Apple view) | Inode (translated, GNU view) |
| --- | --- | --- |
| `/usr` | `1152921500312358906` | `376375` |
| `/usr/bin` | `1152921500312882129` | `376376` |
| `/usr/lib` | `1152921500312882133` | `376771` |

The translated tree is the RootHide AppGroup `.jbroot-<HEX>/usr` (where `libvrootapi.dylib`, `libiosexec.1.dylib`, `su`, `apt`, `ldid` live). The untranslated tree is the firmware `/usr` (where `dyld` lives). Neither tree has a `dyld` on the JB side; the JB side has no `/usr/lib/dyld`.

---

## 3a. Why forked shell processes get `ENOENT`

### The rule

An exec resolves `LC_LOAD_DYLINKER` (`/usr/lib/dyld`) against the **real** filesystem, not through the userspace translation. So:

| Executed path | Resolved executable | `/usr/lib/dyld` in that view | Result |
| --- | --- | --- | --- |
| `/usr/bin/su` (untranslated path) | firmware `/usr/bin/su` | **missing** | `ENOENT` |
| `.jbroot-<HEX>/usr/bin/su` (translated path) | JB `su` | present | runs |
| `/usr/bin/apt`, `/usr/bin/ldid` | firmware path | missing | `ENOENT` |

Measured: `/usr/bin/su`, `/usr/bin/passwd`, `/usr/bin/login`, `/usr/bin/sudo`, `/usr/sbin/shshd`, `/usr/bin/apt`, `/usr/bin/ldid` all fail `ENOENT` (rc 127) from `/bin/sh`, while the same binaries by their `.jbroot-<HEX>/...` path run.

### What is NOT the cause

- **Not setuid.** `/usr/bin/apt` and `/usr/bin/ldid` are `0755` and fail the same way.
- **Not `nosuid`.** `/private/var` is mounted `(apfs, local, nodev, journaled, noatime)` with no `nosuid`, and a setuid binary spawned from this shell demonstrably gets root:
  `ps -o pid,uid,ruid,svuid` for a live `su` spawned by `mobile` shows `UID 0, RUID 501, SVUID 0`. The setuid transition works; the `KernelExecSetuidResolver` restoration is doing its job on this boot.
- **Not the `libiosexec` translation of the *executable* path.** `libiosexec.1.dylib` exports `ie_execv*`, `ie_execvpe`, `ie_posix_spawn*`, `ie_system`, and the `ie_*pwent` family, i.e. it wraps exec-family calls. But `/bin/sh` is itself linked against `libiosexec.1.dylib` + `libvrootapi.dylib` (same as `su` and `ls`), and its **builtin** `exec /usr/bin/su` is not translated (`exec` is a shell builtin, not a libc call), yet it succeeds. The shell also resolves `su` to the JB path via `PATH`/`command -v`. The deciding factor is the literal path handed to the kernel, and the dyld lookup that follows.

### Why `/usr/lib/dyld` is missing in one view

The RootHide translation maps `/usr`, `/bin`, `/var`, ... to the AppGroup overlay for translated processes. That overlay was populated with the **bootstrap** tree (dylibs, ported tools) but not with Apple's `dyld`. `dyld` is not provided by the bootstrap; it is supplied by the firmware at the real `/usr/lib/dyld`, which the translated view hides. Any binary addressed by a translated path therefore finds its dylinker, and any binary addressed by an untranslated path does not.

### Anchor points (static)

- `device/launchdhook/lhook.c:1382-1383` denies injection into `S_ISUID | S_ISGID` targets. This is unrelated to the `ENOENT`: the exec failure happens in the kernel before any dylib injection, and non-setuid binaries fail identically.
- `device/launchctl/README.md:46-51` already records that this bootstrap's `libiosexec1` ships no header/stub, so `ie_posix_spawnp` redirection is not applied in `launchctl`. Same class of gap: the translation layer is partial.

---

## 3b. Why iCleaner hangs and exits `1`

### What is established (static, from the binary itself)

`main` (entry `LC_MAIN` entryoff `497628` → `0x1000797dc`, disassembled with `objdump --macho` on a host copy) is a short prologue:

1. `kCFCoreFoundationVersionNumber < 1240.1` → print `"This executable is not meant to be run on the current iOS version, aborting...\n"`, `exit(1)` (`0x100079904`).
2. `>= 1443.0` → `dlopen("/usr/lib/libjailbreak.dylib", 1)`; if non-NULL, `jb_oneshot_fix_setuid_now(getpid())`.
3. `setuid(0)`; if it returns non-zero → print `"Failed to gain root privileges, aborting...\n"`, `exit(1)` (`0x1000798e8`).
4. `setgid(0)`; same failure branch.
5. `+[ICArgvParser parseArgumentVector:argumentCount:]` then `UIApplicationMain`.

The two doubles were decoded from the binary: `1240.1` at `0x1001476b8` and `1443.0` at `0x100147990`. On iOS 27, `kCFCoreFoundationVersionNumber` is far above both, and `libjailbreak.dylib` is **absent** on this device (`/usr/lib/libjailbreak.dylib`, `.jbroot-<HEX>/usr/lib/libjailbreak.dylib`, `/var/jb/...` all missing), so the `dlopen` branch is skipped and the app proceeds to `setuid(0)`.

Because the binary is `06755`, `setuid(0)` succeeds (the kernel setuid transition is honored, measured in §3a), so neither early `exit(1)` should fire. The remaining `exit` sites are:
- `0x10003e73c`: `exit(1)` when an `NSURLRequest` built from the app's licensing/update URL is nil (`cbz x19, 0x10003e738`). This is a **network** failure, and it is the only `exit(1)` site I can reach by reading control flow.
- `0x100068964`: CLI `-clean` path, `exit(!cleanWithAction:)`.
- `0x1000689b8`: CLI usage error.

### What is established (live)

- The app is a **normal running background app**, not a blocked one: it lives for hours (`29,631,578 ms`) with `spawn role = darwin bg` semantics and is only removed by jetsam's long-idle pass. `launchd` records `service state: running` → `exited`, with no signal and no crash.
- Whether it ever draws a window could not be observed without attaching to a live process, and `ps -M`, `spindump` and `taskinfo` were not exercised because that needs a relaunch (see §2).

### Not the cause (ruled out)

- `iCleanerProCrack.dylib` (filter `com.ivanobilenchi.icleaner`, `TweakInject/iCleanerProCrack.plist`) and its `.roothidepatch -> AutoPatches.dylib`: the executable is setuid, so `exec_handle_sugid` scrubs `DYLD_*` and `lhook.c` denies injection anyway. `AutoPatches.dylib` exists (`300,464` bytes), so the link target is present, but it is unreachable for this app.
- A code-signing `Invalid Page` kill: no such `.ips` exists for the app, and the only iCleaner-related report (`zt_ic_suid`) belongs to a hand-placed `usr/bin` copy (Round 9 §2).

---

## 2. Task 2: what was and was not done live

- **Not relaunched.** Launching `iCleaner` starts `main`, which calls `setuid(0)`/`setgid(0)` and then `UIApplicationMain` with the app's own cleaning and root actions available. There is no read-only launch mode, so a relaunch is a state-mutating risk, and it would also need a fresh pid trace.
- **No clean, no file change, no kill, no reboot.**
- **What was read instead:** the launchd journal (all three rotations), the bundle's codesign/entitlements, the crash-report directories, the two `/usr` views, live process credentials for a spawned `su`, and static disassembly of `main` and every `exit` site.

If an operator authorizes one relaunch, the discriminating test is: launch, then within ~1 s `ps -o pid,uid,ruid,svuid -p <pid>` plus `spindump <pid>` (or `taskinfo`) to see whether it blocks in a BackBoard/RunningBoard handshake or lives in a UIKit run loop with no window, and `oslog --info -p iCleaner` (live only) to capture the app's own log lines. That distinguishes "hang before UI" from "UI up but invisible" and captures the stderr message for the `exit(1)` case.

---

## 4. Long-term fix design (without weakening `lhook.c:1382-1383`)

The setuid denial stays. Nothing here requires injecting into a setuid target.

### A. Fix the root layout so an exec always finds its dylinker (this is the real defect)

The failure is a **split root**, not a missing file: the translated view has the bootstrap `usr` and no `dyld`, the untranslated view has `dyld` and no bootstrap `usr`. Options, cheapest first:

1. **Do not translate `/usr` for processes that need firmware tools.** Scope the vroot translation to the paths RootHide actually must own (`/var`, `/Library`, `/Applications/<app>/.jbroot`), and let `/usr`, `/bin`, `/sbin` fall through to the firmware tree. Cost: the bootstrap's ported binaries then must be addressed by their `.jbroot-<HEX>` path or by a `PATH` entry that points there (which already works today, as `su` runs from its JB path). Benefit: `dyld`, `libSystem` and Apple's `/usr` are always visible, so a setuid exec from any shell stops hitting `ENOENT`.
2. **If `/usr` must be translated**, add the firmware `dyld` (and the rest of Apple's `usr/lib` that the overlay lacks) to the overlay as a fallback, e.g. a `dyld` entry in the AppGroup `usr/lib` that forwards to the cryptex copy. This is a RootHide-side change, not a Liter8-source change, and it must be pinned to the exact firmware dyld (version-bound), never a guessed file.
3. **Verify with a check that fails closed:** at provision time, `test -x /usr/lib/dyld` from a translated shell and `test -x .jbroot-<HEX>/usr/bin/su` from an untranslated one, and refuse to publish the bootstrap if either view is inconsistent. This is the same "readback in the other view" pattern already used for `oslog` (Round 9 §3).

Recommendation: option 1, with option 3 as the regression test. It removes the whole class (not just `su`), and it does not touch the setuid guard.

### B. Make iCleaner work without a setuid target

iCleaner's only hard JB dependency is `dlopen("/usr/lib/libjailbreak.dylib")` + `jb_oneshot_fix_setuid_now`, which is an optional convenience: the app already succeeds with `setuid(0)` because it is `06755`. The two clean directions are:

1. **Keep `06755`, drop the jailbreak dependency:** install a `libjailbreak.dylib` shim that exports `jb_oneshot_fix_setuid_now` as a no-op (the app guards the `dlopen` result, so a valid shim is enough) and place it at the path the app opens. This is a bootstrap-level packaging fix, does not inject into the app, and keeps the setuid guard untouched. It must be a real RootHide/Procursus-compatible ABI, not a stub that changes behavior.
2. **Or drop `06755` and provide root another way:** run the app non-setuid and give it root through the existing `giveMeRoot`-style helper (`/Applications/Sileo.app/giveMeRoot`, `04755`, `flags=0x2(adhoc)`) or a launchd `MachServices` privileged helper. This is the structurally correct fix (the app should not be setuid at all), but it needs the app to cooperate, which a third-party app does not.

Recommendation: B1 as the minimal correct fix (one shim at one path), with B2 as the principled long-term direction only if the app can be modified.

### C. What NOT to do

- Do not weaken `lhook.c:1382-1383` to inject `iCleanerProCrack`/`AutoPatches` into the app. The setuid scrub makes it pointless anyway.
- Do not re-sign the app to `flags=0x2` as a first step. Round 9 §6 already warns this is a shot in the dark, and §3b shows the setuid transition already works, so the signing flag is not the blocker.
- Do not strip the setuid bit silently.

---

## Evidence classification

- **Static (repo/source, binary):** `lhook.c:1382-1383`; `launchctl/README.md:46-51`; the `main` control flow and both CF thresholds (`1240.1`, `1443.0`) decoded from the binary; the `exit` sites; `LC_LOAD_DYLINKER=/usr/lib/dyld`; `libiosexec` symbol list; the `TweakInject/iCleanerProCrack.plist` filter; the `dlopen` of `libjailbreak.dylib`.
- **Exact-firmware:** 22H390 kernel identity (`Darwin 24.6.0`, `PATCHED_ARM64_T8020`), 24B156 userland; the inode split between the two `/usr` trees; the presence of `dyld` only in the untranslated tree.
- **Live-read-only:** the `29,631,578 ms` run and jetsam exit; the `exit(1)` runs; no app `.ips`; `ldid -h` (`flags=0x0`); the file mode/size/sha; the `ps` credential row proving the setuid transition (`RUID 501 → UID/SVUID 0`); `ENOENT` for every untranslated-path exec and success by JB path; `/private/var` without `nosuid`; `oslog` is live-only.
- **Unverified / needs hardware or a relaunch:** whether the app ever renders a window; which `exit(1)` site fires at launch; whether the network URL check is the cause of the `exit(1)` runs; whether option A1 regresses other translated tools.

## Status

`ISSUES`: two root causes are pinned and one is partial.

1. **Exec `ENOENT` (pinned):** `/usr` is two trees. Exec resolves `/usr/lib/dyld` in the real tree, which only the untranslated view has. Setuid is honored (measured), so setuid is not the cause.
2. **iCleaner hang (pinned):** the app runs normally as a background app for hours and is reaped by jetsam; it is not blocked or killed. It most likely never brings up its UI.
3. **iCleaner `exit(1)` (partial):** comes from one of the app's own `exit(1)` sites (root check or the nil-URL licensing check); the exact one needs one authorized relaunch with live `oslog`.
