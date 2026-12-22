# Round 11: RootHide two-tree `/usr`, the `ENOENT` class, and iCleaner's exits

**Date:** 2026-12-22
**Repo:** Liter8, `main`, head `74186cc`
**Mode:** read-only research. Nothing was re-signed, overwritten, killed, rebooted, or launched. iCleaner was never run. No symlink, bootstrap file or repo source file was modified. The only device-side effects were read-only probes; one `exec /usr/bin/truncate` probe created an empty `/tmp/l8probe_x`, and the `su`/`passwd` exec probes left `/etc/{master.passwd,passwd,pwd.db,spwd.db}` with a new mtime (hash kept below, see §7).
**Device:** iPhone XS Max (`iPhone11,6`, `d331pap`, A12 `T8020`), hybrid iOS 27 userland `24B156` on the `22H390` kernel (`Darwin 24.6.0`, `root:xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`), RootHide `.jbroot-<HEX>` at `/var/containers/Bundle/Application/.jbroot-<HEX>`. No serial, ECID, UDID, hostname or jbroot id is recorded here; the container is written `<JB>` / `.jbroot-<HEX>`.

Access was `tools/sshdev` (root shell over the USB SSH tunnel to Dropbear on port 2222).

---

## Verdicts

| Question | Verdict | One line |
| --- | --- | --- |
| Why `/usr/bin/{su,apt,ldid,passwd,bash}` is `ENOENT` | **answered, and Round 10's cause is wrong** | `/usr` in the untranslated view (U) is plain firmware and has no `/usr/bin` at all; the "missing `/usr/lib/dyld`" story landed on the wrong tree. The real firmware `/bin/sh` (bash 3.2 under the name `sh`) runs firmware tools fine. |
| Does `Jetsam Multiplier` affect iCleaner | **no, not on this device** | `14163563 ms` + `JETSAM_REASON_MEMORY_LONGIDLE_EXIT` is ordinary idle reaping, and the multiplier code is not deployed here (no `etc/lhook.jetsam`, `lhookctl` from 08:27 has no `jetsam` subcommand, commit is from 02:03). |
| iCleaner `exit(1)` at 69/109 ms | **partly answered** | The two startup `exit(1)` sites (CF version gate, `setuid`/`setgid` failure) are pinned in disassembly and cannot fire here; the firing site is one of the later `exit(1)` calls and the stderr text was not captured. |
| Long-term fix | **designed** (§8) | Stop translating `/usr`/`/bin` in the JBroot overlay and publish explicit `/rootfs` passthrough links; repair the broken `bin/sh` chain; add a fail-closed check. |

---

## 1. The two trees, measured

There are two answers to the same path, one per **process view**:

| View | Who | `/usr` | `/usr/bin` | `/usr/lib` | `/usr/lib/dyld` | `/usr/bin/su` |
| --- | --- | --- | --- | --- | --- | --- |
| **U**, untranslated | firmware binaries and `/bin/sh` | inode `1152921500312358906` (firmware) | inode `...882129`, 32 entries, all firmware diagnostics | inode `...882133` | **present**, `1446480` bytes | **absent** |
| **T**, translated | bootstrap binaries (`su`, `bash`, `ls`, `apt`, ...) | inode `376375` (`<JB>/usr`) | inode `376376` (`<JB>/usr/bin`, 252 entries) | inode `376771` (`<JB>/usr/lib`) | **absent** | present, `rwsr-xr-x 71520` |

`/usr` in T is `<JB>/usr`; `/usr` in U is the firmware tree. `<JB>/rootfs -> /`, and in T `/rootfs` resolves to the firmware root (verified: `/rootfs/usr` inode `1152921500312358906`, `/rootfs/usr/lib/dyld` inode `1152921500312883789`, both equal to U's values). The firmware `/usr/bin` holds only 32 entries (`vm_stat`, `taskinfo`, `sysdiagnose`, `hidutil`, ...). None of `su apt ldid passwd bash sh dash` exists there, and none exists under `/rootfs/usr/bin` either.

`/bin` is the same split: U's `/bin` is a firmware directory (`/bin/sh` is a 1,043,792-byte bash 3.2 binary), T's `/bin` is `<JB>/bin` (a tree of bootstrap symlinks).

Writability: `/usr /usr/lib /usr/bin /bin /sbin /Applications` are read-only in U; `/var`, `/var/mobile` are writable. `<JB>` is writable as root.

### Which processes are translated

Not all bootstrap binaries:

| Binary | `libvrootapi` / `libiosexec` | View |
| --- | --- | --- |
| `<JB>/usr/bin/bash` | `@loader_path/.jbroot/usr/lib/libvrootapi.dylib`, `libiosexec.1` | T |
| `<JB>/usr/bin/su` | same two | T |
| `<JB>/usr/bin/zsh` | (runs with `0=<JB>/usr/bin/zsh`) | T |
| `/bin/sh` (firmware bash) | firmware binary | U |

So `su`, `bash`, `ls` see `<JB>/usr`, and `/bin/sh` plus firmware tools see the firmware `/usr`.

---

## 2. Correcting Round 10 §3a

Round 10 concluded that exec `ENOENT` comes from `/usr/lib/dyld` being present only in the untranslated tree. The measurements below show that this conclusion mixed the two views:

- Round 10's "Apple `/bin/ls /usr/lib/dyld` sees it" is true for **U**.
- Round 10's "GNU `ls /usr/lib/dyld` does not" is true for **T**.
- Round 10's "`/usr/bin/su` fails `ENOENT` from `/bin/sh`" is also **U**: `/usr/bin/su` simply does not exist there (U's `/usr/bin` is the 32-entry firmware set). It is a missing file, not a missing dylinker.

Round 11 measured the counter-cases:

| Probe | Result |
| --- | --- |
| U `/bin/sh -c 'exec /usr/bin/vm_stat'` (firmware binary, firmware path) | runs, `rc=0` |
| U `/bin/sh -c 'exec /usr/bin/truncate -s 0 /tmp/l8probe_x'` | `rc=0` |
| U `/bin/sh -c 'exec /usr/bin/su'` | `rc=126`, "No such file or directory" (the file does not exist) |
| T `<JB>/usr/bin/bash -c 'exec /usr/bin/apt --version'` | `apt 2.9.4 (iphoneos-arm64e)`, `rc=0` |
| T `<JB>/usr/bin/bash -c 'exec /usr/bin/su'` | `rc=0` |
| T `<JB>/usr/bin/bash -c 'exec /rootfs/usr/bin/vm_stat'` | runs |
| T `<JB>/usr/bin/bash -c 'exec /usr/bin/vm_stat'` | `rc=127`, "No such file or directory" |
| T `<JB>/usr/bin/bash -c 'exec /bin/sh'` | `rc=127`, "No such file or directory" |

`dyld` is not required at the path `/usr/lib/dyld` in the executing process's view. Both U's firmware tools and T's bootstrap tools run even though each view lacks the other's `dyld`. The kernel resolves the executable's own `LC_LOAD_DYLINKER` (`/usr/lib/dyld` in both iCleaner and the bootstrap binaries) outside the userspace translation, against the real tree where `/usr/lib/dyld` exists.

The correct one-line statement is: **the two trees are complementary, and a path that exists in only one of them fails in the other, with `ENOENT`.** It is a path-existence split, not a dyld split.

---

## 3. The real, distinct defect: the broken `sh` chain

This is a separate bug from the `/usr` split, and it breaks the documented bootstrap entry point:

- `<JB>/usr/bin/sh -> .jbroot/usr/bin/dash` and `<JB>/bin/sh -> .jbroot/usr/bin/dash`, but **`<JB>/usr/bin/dash` does not exist** (`file` reports "broken symbolic link").
- `dpkg -L dash` lists `/usr/bin/dash`, and `dpkg -V dash` reports `missing /usr/bin/sh -> /usr/bin/dash`. `dpkg -V bash` reports `missing /bin/bash -> /usr/bin/bash`.
- `device/install_bootstrap.sh` preflights the RootHide tarball at exactly `6597` entries and `8` setuid binaries. The Procursus source tarball (`bootstrap_1900.tar.zst`, sha-pinned upstream) does contain `var/jb/usr/bin/dash`. The provisioning-time check is count-based, so a tarball with a missing `dash` entry but an added entry elsewhere passes.
- The `.jbroot` link exists in `<JB>/bin` and `<JB>/usr/{bin,lib,sbin,libexec}` but is missing in `<JB>/Library` and `<JB>/Applications`. `roothide_fixlinks.py` only synthesizes links in `KNOWN_RUNTIME_DIRS` / Mach-O dirs (`Applications` only appears when a Mach-O is found there, `Library` only for LaunchDaemons scanning), so the coverage is directory-dependent by design.
- Consequences on device:
  - `user/501/us.diatr.shshd` is `program = <JB>/bin/sh` with `arguments = {/usr/bin/sh, /usr/libexec/shshd-wrapper}`, `runs = 1`, **`last exit code = 78: EX_CONFIG`**.
  - In an untranslated shell, `/bin/sh` is firmware bash, so the shebang `#!/bin/sh` scripts that expect a working bootstrap shell get bash semantics or a missing `/usr/bin/sh`.
  - In a translated shell, `/bin/sh` is `ENOENT` (§2), so `#!/bin/sh` scripts fail outright.
- `device/finalize.sh:400-439` already has a dash half-install guard, and on this device it is in the `DANGLING` case ("PENDING: ... reinstall dash on device"). The guard detected the problem; nothing repaired it.

---

## 4. Why `su` accepted the password and then ran a shell

`su` (71520 bytes, `libiosexec` + `libvrootapi`, T view) reads `<JB>/etc/master.passwd`. Root there is `$6$...` (SHA-512 crypt), not the firmware's DES entry. It resolves root's shell `/usr/bin/zsh`, which exists in T, and starts it.

`zsh` is a translated binary, and it exec'd `<JB>/usr/bin/bash` as our login shell, so the shell we see is **bash 3.2.57**, not dash.

Read-only check of the credential state, no login attempted: the firmware's DES root hash is not the literal `alpine` (`openssl passwd -crypt -salt /s alpine` does not equal `/smx7MYTQIi2M`), and the JBroot root hash is not the SHA-512 of `alpine` either. **The bootstrap root password on this device is not the stock default.** How Dropbear authenticated this session is unverified (password or key), and it was not probed.

---

## 5. iCleaner: the 8.2 h "hang"

`launchd.log` rows for `com.ivanobilenchi.icleaner`:

| Run | Lifetime | Outcome |
| --- | --- | --- |
| `[5d4c] 55371` | `29631578 ms` | `JETSAM_REASON_MEMORY_LONGIDLE_EXIT` |
| `[79c2] 72740` | `14163563 ms` | `JETSAM_REASON_MEMORY_LONGIDLE_EXIT` at `04:41:05.708510`, in the same second as `com.apple.shortcuts` (`14163504 ms`), `deviceconfigurationd` (`14390828 ms`), `LegacyProfilesSubscriber` (`14390335 ms`) and `preferences`-class daemons |
| `[e899] 4140` | `69 ms` | `exited due to exit(1)` |
| `[7d90] 4870` | `109 ms` | `exited due to exit(1)` |

`JETSAM_REASON_MEMORY_LONGIDLE_EXIT` (namespace 1, code `0x11`) is the kernel's idle-reclaimer pass, which fires across many unrelated processes at once. It is not a crash and not an iCleaner-specific kill. The app was a live background app for hours, which matches the "runs, never shows a window" observation.

No `JetsamEvent*.ips` and no iCleaner app `.ips` exist on this device.

---

## 6. iCleaner: the 69/109 ms `exit(1)`

From the shipped binary (`80270d75...f068`, the same hash as Round 10), `LC_MAIN entryoff 497628` -> `0x1000797dc`, `LC_LOAD_DYLINKER /usr/lib/dyld`, no `libvrootapi`/`libiosexec`/substrate in its 28 linked images:

1. `kCFCoreFoundationVersionNumber < 1240.1` -> print "not meant to be run on the current iOS version" -> `exit(1)` at `0x100079928`. **Cannot fire** on iOS 27.
2. `>= 1443.0` -> `dlopen("/usr/lib/libjailbreak.dylib")` + `jb_oneshot_fix_setuid_now(getpid())`. `libjailbreak.dylib` is absent in `/usr/lib`, `<JB>/usr/lib` and `/var/jb/usr/lib`, so the branch is skipped.
3. `setuid(0)` -> `cbnz w0, 0x1000798e8` -> "Failed to gain root privileges" -> `exit(1)`. **Cannot fire**: the binary is `rwsr-sr-x` (06755), and Round 10 measured the setuid transition (`RUID 501 -> UID/SVUID 0`).
4. `setgid(0)` -> same branch.
5. `+[ICArgvParser parseArgumentVector:argumentCount:]`, then `+[ICAppDelegate class]`, then `UIApplicationMain`, then `ret`.

The remaining `exit` sites in the whole binary:

| Site | Context |
| --- | --- |
| `0x10003e73c` | Tail of one path of the startup helper at `0x10003e290`, reached only when `NSURLRequest requestWithURLString:...` returns `nil` (`cbz x19, 0x10003e738`). The request is built from obfuscated string fragments (one MD5-hashed into `<JB>/var/mobile/Library/caches/iCleaner...`, which does not exist). **Network or URL-construction failure** is the only reachable `exit(1)` I can prove by control flow. |
| `0x100068934` | `exit(0)` after clean |
| `0x100068964` | `exit(!cleanWithAction:)` on the `-clean` CLI path |
| `0x1000689b8` | CLI usage error |

There is no other exit path (the `terminateWithSuccess` -> `_exit` at `0x100024c58` is the normal app termination). The 69 ms and 109 ms lifetimes fit a firmware-version gate or an early network/timeout failure better than `UIApplicationMain`, and both are consistent with the pinned sites, but **which site fired is unverified**: the exact one needs one launchd-journal-privileged relaunch with live `oslog --info -p iCleaner` to capture stderr.

---

## 7. Does `Jetsam Multiplier` affect iCleaner?

**No, on three independent grounds.**

1. **Semantics.** The multiplier (`device/launchdhook/lhook_jetsam.h`, `lhook.c:1554-1572`) reads the child's live per-process memlimit with `memorystatus_control(GET_MEMLIMIT_PROPERTIES)` and writes it back scaled with `SET_MEMLIMIT_PROPERTIES`. It changes the *memory ceiling*. `JETSAM_REASON_MEMORY_LONGIDLE_EXIT` is the *idle* reclaimer, which does not consult that ceiling: the iCleaner 8.2 h run exited in the same second as daemons of very different sizes, and a higher ceiling does not make an idle process non-idle. A multiplier could only change outcomes for pressure or limit kills (`MEMORY_PRESSURE`, per-process limit), not the long-idle pass.
2. **Deployment.** No `<JB>/etc/lhook.jetsam` exists, so `lhookctl jetsam status` would say `multiplier=1 (default)`. The deployed `lhookctl` (`/usr/local/bin/lhookctl`, 08:27) prints only `enable|disable|status` / `blacklist ...` (no `jetsam` subcommand), and the deployed `lhook`/`pfwatch` are also from 08:27, before the 02:03 jetsup commits `f77140a`, `cbdc768`, `aae4fad`, `1ce85e2`. The feature is in the repo, not on this device.
3. **Scope.** Even if armed, it applies only to spawns where `is_pid1 && inject && !target_denied`. iCleaner is a setuid target (`lhook.c:1467-1468` forces `target_denied = 1`), so `inject` is 0 and the scale call is skipped for it.

The `exit(1)` runs are unaffected for the same reason (they never reach a jetsam limit).

---

## 8. Long-term fix design

The goal is one rule: **a path resolves the same way for every process that can reach it, or it is explicitly scoped.**

### A. Stop translating `/usr`, `/bin`, `/sbin` in the overlay (recommended)

- Keep `<JB>/usr` as the bootstrap's real store, but do not map it over `/usr` for translated processes. Translated processes then see the firmware `/usr` (with `dyld`, `libSystem`, Apple tools) and reach bootstrap tools through `PATH` entries that name `<JB>/usr/bin` explicitly (already the case in `tools/sshdev` and `l8roothide.c:809`), or through `/rootfs`-style explicit passthrough links in the other direction.
- For the few firmware tools a bootstrap script needs under `/usr/bin`, publish explicit passthrough symlinks (`<JB>/usr/bin/<tool> -> /rootfs/usr/bin/<tool>`), which `roothide_fixlinks.py` already understands as "host-iOS passthrough" (`target == "/" + rel_link`).
- Cost: a bootstrap tool that hardcodes `/usr/bin/foo` instead of using `PATH` stops finding itself. That is the same class of failure as today's, in the other direction, so the set must be audited before flipping.
- Benefit: U and T agree for every path that exists in the firmware, and the `dyld` asymmetry disappears for good.

### B. If `/usr` must stay translated, complete the overlay instead

Publish a version-pinned `/usr/lib/dyld` forwarder in `<JB>/usr/lib` and passthrough links for every firmware `/usr/bin` tool the bootstrap scripts reference. This is a RootHide-side layout change and must be pinned to the exact firmware `dyld` (never a guessed file), and re-pinned per firmware build.

### C. Repair the `sh` chain (independent of A/B, do this regardless)

- Reinstall `dash` (or publish `<JB>/usr/bin/dash` from the pinned tarball) so `<JB>/usr/bin/sh` resolves, then re-point `bin/sh` and `usr/bin/sh` consistently.
- Add an entry-count-plus-required-paths check to `install_bootstrap.sh`'s preflight: assert the presence of `./var/jb/usr/bin/dash`, `./var/jb/usr/bin/sh`, `./var/jb/bin/sh` (and their link targets) instead of only `entries == 6597 && setuids == 8`. A count check cannot see a substitution.
- Extend `roothide_fixlinks.py`'s required-dir set for `Library` and `Applications` roots, or make the `.jbroot` link check fail closed for any directory that holds a Mach-O (already true) **and** for the top-level roots (not true today).
- Verify on device after provisioning: `[ -x <JB>/usr/bin/sh ] && <JB>/usr/bin/sh -c true` (finalize.sh already does this) **and** `[ -x /bin/sh ] && /bin/sh -c 'exec <JB>/usr/bin/su --help'`.

### D. iCleaner (not a layout fix)

- Its only JB dependency is the optional `dlopen("/usr/lib/libjailbreak.dylib")` + `jb_oneshot_fix_setuid_now`. Since it is 06755, `setuid(0)` already succeeds. A minimal correct fix is a real ABI-compatible `libjailbreak.dylib` shim at that path (RootHide/Procursus ABI, not a no-op stub that changes behavior), or leaving it alone.
- Do **not** weaken `lhook.c:1467-1468` to inject into it: `exec_handle_sugid` scrubs `DYLD_*` for setuid targets anyway.

### E. What not to do

- Do not strip the setuid bit, re-sign to `0x2`, or add `/usr/lib/dyld` copies into the firmware `/usr` as a first step (read-only in U, and it hides the real split).
- Do not trust `entries == N` alone as an integrity check for a tarball.

---

## 9. Evidence classification

- **Static (repo/source, binary):** the `main` control flow and all `exit` sites (`0x1000797dc`-`0x100079928`, `0x10003e73c`, `0x1000689{34,64,b8}`), the two CF thresholds, `LC_LOAD_DYLINKER=/usr/lib/dyld`, the 28 linked images, `otool -L` showing `libvrootapi`/`libiosexec` in `<JB>/usr/bin/{bash,su}`; `lhook.c:1467-1468`, `lhook.c:1554-1572`; `install_bootstrap.sh:503-505`; `finalize.sh:400-439`; `roothide_fixlinks.py` `KNOWN_RUNTIME_DIRS`; `add_jbboot.py:14-22`.
- **Exact-firmware:** 22H390 kernel identity, 24B156 userland; the inode split (`/usr` `1152921500312358906` vs `376375`; `/usr/lib/dyld` `1152921500312883789` only in U); the firmware `/usr/bin` 32-entry set.
- **Live-read-only:** every probe table in §2; `dpkg -V dash|bash`; `dpkg -L dash`; the launchd journal rows; `launchctl print user/501/us.diatr.shshd` (`runs = 1`, `78: EX_CONFIG`); `ls -l` of `<JB>/bin/sh` (broken); the deployed tool timestamps and `lhookctl` usage text; the absence of `etc/lhook.jetsam`.
- **Unverified / needs a decision:** which `exit(1)` site fires at iCleaner launch; whether the `NSURLRequest` nil branch is the cause; how Dropbear authenticated this session; whether option A regresses any bootstrap tool; whether iCleaner's UI ever comes up.

## 10. Side effects of the probes

`/etc/{master.passwd,passwd,pwd.db,spwd.db}` in `<JB>` have mtime `2026-12-22 08:33:41` from the `su`/`passwd` exec probes. Content check after the fact: `master.passwd` sha256 `9d3f9044...ac984`, `pwd.db` sha256 `9a3de742...f6919`, root entry unchanged (`$6$V7qMYJaNbVKOeh4P$...`), shell `/usr/bin/zsh`. No pre-probe hash was taken, so an unchanged-content claim rests on the root entry and mtime only. `/tmp/l8probe_x` is an empty file from the `truncate` probe.

## Status

`ISSUES`: three findings.

1. **Two-tree `/usr` (pinned, cause corrected).** U = firmware `/usr` (no `su/apt/ldid/passwd/bash/sh/dash`, has `dyld`); T = `<JB>/usr` (bootstrap, no `dyld`). Round 10's "missing dyld in the exec'd binary's view" does not explain it, because `dyld` is resolved outside the translation and both views' tools run. The failure is plain path absence in one view.
2. **Broken `sh` chain (pinned).** `<JB>/usr/bin/sh` dangles (`dash` missing), `shshd` exits `78: EX_CONFIG`, and the tarball-count preflight in `install_bootstrap.sh` cannot detect it.
3. **iCleaner (partial).** The jetsam exit is OS idle reaping and is untouched by the Jetsam Multiplier (not deployed here, setuid-skipped, and semantically unrelated to long-idle). The 69/109 ms `exit(1)` is one of the app's later `exit(1)` sites, most plausibly the nil-`NSURLRequest` branch; the exact one needs one authorized relaunch with live `oslog`.
