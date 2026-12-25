# Settings "Userspace Reboot" Row + `pfwatch` Request-Watch Design

- **Date:** 2026-12-17
- **Branch:** `t3/dd8c77e2`
- **Merge-base SHA:** `a5328f359f28e2f76d0c385807398d74d73fe43d` (`a5328f3`)
- **Target hardware & firmware:** **iPhone XS Max (`iPhone11,6` / `d331pap`, A12 `T8020`, `chipID 0x8020`, `boardID 0x1A`) on iOS 18.7.12 (`22H390`)**, kernel `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020` (PPL without TXM/SPTM). Profile `iphone11,6-d331pap-22H390` remains **`.experimental`** in `DeviceWorkflowRegistry`; nothing in this design promotes it or claims hardware verification.
- **Primary-source research inputs:**
  - [`docs/research/SETTINGS_REBOOT_ROW.md`](../../research/SETTINGS_REBOOT_ROW.md)
  - [`docs/research/PFWATCH_REBOOT_WATCH.md`](../../research/PFWATCH_REBOOT_WATCH.md)
  - [`docs/superpowers/specs/2026-12-17-untethered-design.md`](2026-12-17-untethered-design.md)
  - [`docs/runs/UNTETHERED_RUNBOOK.md`](../../runs/UNTETHERED_RUNBOOK.md)

---

## 1. Intent and the Why

Liter8 already provides a semi-tethered userspace reboot helper (`/usr/local/bin/l8reboot`, rootless wrapper `/var/jb/usr/bin/l8reboot`, and host command `liter8 fw userspace-reboot`) that restarts PID 1 (`/sbin/launchd`) via `reboot3(RB2_USERREBOOT)` while keeping the patched kernel, PPL patches, loaded `StaticTrustCache`, and kernel personas in memory. Today, triggering it still requires SSH from a computer or an on-device terminal app (`sudo /var/jb/usr/bin/l8reboot`).

The operator's goal is to trigger that same semi-tethered userspace reboot directly from the iOS **Settings** app with no Mac, RP2350, or terminal, while keeping the privilege boundary strictly fail-closed:

```text
Settings > General > [new row "Userspace Reboot"] > confirm alert
  -> Preferences-only tweak (l8rebootui.dylib, running as mobile) writes a one-shot request file on Data
     -> pfwatch (root, already running under the com.jbboot launchd job) polls for it every ~2s
        -> validates request + unlinks it before acting
        -> verifies /usr/local/bin/l8reboot (root, 0755, sha256 == /private/var/root/.liter8/l8reboot.sha256)
        -> forks & execs /usr/local/bin/l8reboot (no shell, no PATH lookup, fixed argv)
           -> launchd re-execs; jailbreak survives
```

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Add one row (`"Userspace Reboot"`) to **Settings > General** via a standalone, `Preferences`-only `TweakInject` dylib (`device/rebootui/l8rebootui.dylib` + `l8rebootui.plist`) using only `class_getInstanceMethod` + `method_setImplementation` with exact ObjC type-encoding checks.
- Confirm with a `UIAlertController` alert explaining that the screen goes dark for about a minute and the jailbreak stays active; **Cancel** does nothing, **Userspace Reboot** atomically writes `/private/var/mobile/.liter8-reboot-request` and logs one line.
- Extend `pfwatch` (`device/photoforce/pfwatch.m` + pure-C `device/photoforce/pfwatch_reboot.h`) to poll for `/private/var/mobile/.liter8-reboot-request` every ~2 seconds without altering its PosterBoard repair cadence or `com.jbboot` supervision, validate request ownership/mode/regular-file status, unlink it before acting, verify `/usr/local/bin/l8reboot` against `/private/var/root/.liter8/l8reboot.sha256`, and execute it safely in a child process.
- Build and deploy `l8rebootui.dylib` + `l8rebootui.plist` through `device/fetch_payloads.sh` (`tweaks`) and `device/sshrd_provision.sh` (`TWEAK_SET`, covered by `--check` hash/readback verification).
- Cover both components with host-only automated tests (`Tests/pfwatch-reboot-watch-tests.py`, `Tests/l8rebootui-tests.py`, extended `Tests/l8reboot-provision-assert.sh`, wired into `Makefile` `integration:`) and update `README.md`, `device/README.md`, and `docs/runs/UNTETHERED_RUNBOOK.md`.

### Non-Goals
- No home-screen app icon (standing non-goal).
- No changes to `device/localauthfix/l8localauth.m` or `l8localauth.plist`.
- No changes to `lhook`, `lhook.deny`, or the injection session guard (`SESSION_GUARD.md`).
- No new launchd job and no changes to the signed `/System/Library/xpc/launchd.plist` service cache.
- No `sudo`/`sudoers` changes (`mobile` gains no passwordless root rule).
- No promotion of `iphone11,6-d331pap-22H390` past `.experimental` and no hardware claims.

### Anti-Goals
- Never call `reboot(2)` or `kill(1, SIGTERM)`. Only `/usr/local/bin/l8reboot` performs `reboot3(RB2_USERREBOOT)`, and only as root.
- Never patch signed executable pages inline (`MSHookFunction` / `EKHook`) or use `__DATA,__interpose` or `-Wl,-undefined,dynamic_lookup` in `l8rebootui.dylib` (`22H390` has no `kernel-codesign-invalid` relaxation, so signed-page writes trigger `CODESIGNING / Invalid page`).
- Never delay or break `pfwatch`'s existing PosterBoard repair loop, single-instance lock, or `com.jbboot` `KeepAlive: {"SuccessfulExit": False}` supervision.
- Never allow a persistent request file to cause an infinite userspace-reboot loop (`unlink` MUST succeed before acting).

---

## 3. Approaches Considered

| Approach | Description | Trade-offs | Decision |
| --- | --- | --- | --- |
| **A. New launchd daemon or `sudoers` rule for `mobile`** | Add a dedicated launchd helper to `launchd.plist` or grant `mobile` passwordless `sudo /usr/local/bin/l8reboot`. | Mutating `launchd.plist` breaks the exact-daemon-count guard (`628 + 3`) and risks boot stability; passwordless `sudo` expands attack surface and violates operator constraints. | **Ruled out** |
| **B. Combine into `l8localauth.dylib`** | Add the Settings row inside `device/localauthfix/l8localauth.m`. | Couples userspace reboot to the opt-in domestic passcode marker (`.liter8-localauth`) and `SpringBoard`/`coreauthd` injection filter. | **Ruled out** |
| **C. Separate `Preferences`-only tweak (`l8rebootui.dylib`) + `pfwatch` request-watch duty** | `l8rebootui.dylib` (`Executables: [Preferences]`) appends `"Userspace Reboot"` in Settings > General and writes `/private/var/mobile/.liter8-reboot-request`; root `pfwatch` (already supervised by `com.jbboot`) polls, unlinks, verifies `l8reboot` SHA-256 against `/private/var/root/.liter8/l8reboot.sha256`, and runs it. | Zero launchd-cache edits, zero `sudo` changes, zero `lhook` changes, clean privilege separation, host-testable end-to-end, and `touch /private/var/mobile/.liter8-reboot-request` works as an independent trigger even without UI injection. Row appears only while `lhook` injection is enabled (`lhookctl enable` or `/var/jb/.lhook_autoenable`). | **Chosen (Operator-approved)** |

---

## 4. Operator-Approved Decisions vs. Orchestrator Calls

### Operator-Approved (Binding)
1. Separate `device/rebootui/l8rebootui.dylib` + `l8rebootui.plist` (`Executables: [Preferences]`), identifier `com.liter8.l8rebootui`, fat `arm64`+`arm64e`, ad-hoc signed via bundled `ldid`, zero entitlements, no `__interpose`, no `get-task-allow`/`task_for_pid-allow`.
2. Request file path `/private/var/mobile/.liter8-reboot-request`, accepted only if regular file owned by `mobile` or `root`, not group/other writable, not a symlink, unlinked before acting.
3. `pfwatch` polls every ~2 s, verifies `/usr/local/bin/l8reboot` (regular file, root-owned, mode `0755`, not group/other writable, SHA-256 matches `/private/var/root/.liter8/l8reboot.sha256`), executes with no shell / no PATH lookup / fixed argv, logs + deletes + keeps running on any failed check, and preserves existing PosterBoard behavior when no request exists.
4. No new launchd job, no launchd-cache change, no `sudo` change, no `lhook` / `SESSION_GUARD` change, no `l8localauth` change, no app icon.

### Orchestrator Calls (Your Call — with Rationale and Cost if Wrong)

1. **Hook `PSGGeneralController` (`Settings > General`) rather than `PSUIPrefsListController` (root list):**
   - *Call:* Target `PSGGeneralController` (`GeneralSettingsUI.framework`) via lazy `objc_addLoadImageFunc` matching `"/GeneralSettingsUI.framework/"` and `"/Preferences.framework/"`.
   - *Why:* `SETTINGS_REBOOT_ROW.md` §1–2 proved from iOS 18 runtime headers and `ipsw-diffs` that `PSUIPrefsListController` and `PSUIPrefsRootController` were removed in iOS 18.0 (`22A5282m`) when the Settings root list moved to SwiftUI, whereas `PSGGeneralController` (`: PSListController`, with `-[PSGGeneralController specifiers]`) remains UIKit across iOS 15–18 (`18.5`, `18.7.6`–`18.7.7`).
   - *Cost if wrong:* If a future build renames `PSGGeneralController`, `objc_lookUpClass` returns `Nil` and the tweak fails closed as a no-op (row simply absent, zero crash); updating the class name is a 1-line edit.

2. **Row injection via `-[PSGGeneralController specifiers]` + tap interception via `tableView:didSelectRowAtIndexPath:` & `performButtonActionForSpecifier:`:**
   - *Call:*
     - Hook `-[PSGGeneralController specifiers]` (`"@@:"`, 2 args, `l8_swap_exact`). Call `orig`; if `orig` already contains a specifier whose `identifier` is `@"L8_USERSPACE_REBOOT"`, return `orig` unchanged. Otherwise build a group specifier (`PSGroupCell = 0`, ID `@"L8_USERSPACE_REBOOT_GROUP"`) and button specifier (`PSButtonCell = 13`, ID `@"L8_USERSPACE_REBOOT"`, title `@"Userspace Reboot"`, `enabled = @YES`, `target = self`, `buttonAction = @selector(l8_rebootRowAction:)`), append both to `[orig mutableCopy]` (avoiding iOS 18's immutable `NSArray` crash), update `_specifiers` ivar via `class_getInstanceVariable` + retain/release under `-fno-objc-arc`, and return the updated array.
     - Hook `tableView:didSelectRowAtIndexPath:` (`"v@:@@"`, 4 args, `l8_swap_exact`) and `performButtonActionForSpecifier:` (`{"B@:@", "c@:@"}`, 3 args, `l8_swap_any`) via `class_getInstanceMethod(PSGGeneralController, ...)`. Both replacements strictly guard `[self isKindOfClass:gGeneralClass]` and `[[spec identifier] isEqualToString:@"L8_USERSPACE_REBOOT"]`, forwarding all other controllers and rows directly to `orig`. On match: deselect row (in `didSelectRowAtIndexPath:`), check `[self presentedViewController] == nil`, and present `UIAlertController` (`UIAlertControllerStyleAlert = 1`).
   - *Why:* Avoids `class_addMethod` on Apple classes, avoids `buttonAction` 0-arg vs 1-arg ABI ambiguity across iOS 15–18, handles iOS 18's immutable `NSArray` from `-specifiers`, survives `reloadSpecifiers` / `reloadAsyncSpecifiersWithCompletion:` without duplicating the row, and covers both touch and accessibility/VoiceOver activation.
   - *Cost if wrong:* If `22H390` `PSListController` requires `prepareSpecifiersMetadata` or `addSpecifiersFromArray:animated:` instead of `_specifiers` ivar sync (flagged `UNVERIFIED` in `SETTINGS_REBOOT_ROW.md` §8), the tweak is isolated in `device/rebootui/l8rebootui.m` and can be updated and re-staged to `/var/jb/usr/lib/TweakInject/` without a DFU cycle.

3. **Zero `UIKit` / `Preferences` linkage in `l8rebootui.dylib` (`-framework Foundation` only):**
   - *Call:* Resolve `PSSpecifier`, `UIAlertController`, and `UIAlertAction` dynamically via `objc_lookUpClass` and call selectors with typed `objc_msgSend` casts; verify `otool -L` rejects `UIKit`, `Preferences`, `GeneralSettingsUI`, `PreferencesUI`, and `LocalAuthentication`.
   - *Why:* Matches `device/localauthfix/build.sh` and enables running macOS host self-tests (`build.sh --host-test-only`) with mock classes without requiring the iOS SDK.
   - *Cost if wrong:* None; strictly safer and more testable.

4. **Request file mode `0600` written atomically by `l8rebootui.dylib` (and Seatbelt writability boundary):**
   - *Call:* Keep the operator-approved path `/private/var/mobile/.liter8-reboot-request` (parameterized by a single macro `L8_REBOOTUI_REQUEST_PATH` / `PFWATCH_REQUEST_PATH`). `l8rebootui.dylib` writes it via `mkstemp("/private/var/mobile/.liter8-reboot-request.XXXXXX")`, `fchmod(fd, 0600)`, writes `"1\n"`, `fsync(fd)`, `close(fd)`, `rename(tmp, req_path)`, and logs one line via `os_log`. On any error, unlinks `tmp` and logs failure. At constructor time, `l8rebootui.dylib` checks `strcmp(progname, "Preferences") == 0`; if false, returns immediately with zero work. If true, checks `access(parent_dir, W_OK | X_OK) == 0`; if false, logs one static `os_log_error` line (zero heap allocation, no `objc_addLoadImageFunc`, no hooks) so a Seatbelt denial on `/private/var/mobile` is immediately diagnosable via `oslog` rather than silent, and returns.
   - *Why:* Honors the binding operator-approved request path and constructor no-op gate while addressing the builder-check finding that `Preferences` Seatbelt writability of `/private/var/mobile` vs `/private/var/mobile/Library/Preferences` is `UNVERIFIED` on `22H390` hardware. `0600` satisfies `(st_mode & 0022) == 0`, prevents group/other tampering, and is readable/unlinkable by root `pfwatch`.
   - *Cost if wrong:* If `22H390` Seatbelt denies `Preferences` writes to `/private/var/mobile`, `oslog` immediately reports the denial (and `touch /private/var/mobile/.liter8-reboot-request` over SSH still works), and moving the shared macro to `/private/var/mobile/Library/Preferences/.liter8-reboot-request` is a 2-line change across `pfwatch_reboot.h` and `l8rebootui.m`.

5. **`pfwatch` child execution via `fork()` + `execve()` + `waitpid()` (NOT direct `execl`, NOT `posix_spawn`):**
   - *Call:* In `device/photoforce/pfwatch_reboot.h`, execute `/usr/local/bin/l8reboot` by calling `fflush(NULL)`, `fork()`, in the child performing only async-signal-safe operations (`open("/dev/null", O_RDONLY)` -> `dup2` to `STDIN_FILENO`; `dup2` pre-opened safe log fd (or `/dev/null`) to `STDOUT_FILENO`/`STDERR_FILENO`; `execve(bin_path, argv, clean_envp)` with `argv = {"l8reboot", NULL}` and `clean_envp = {"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", NULL}`; `_exit(127)` on failure), and in the parent calling `waitpid(child, &status, 0)` retrying `EINTR` (with `SIGCHLD` kept at `SIG_DFL`).
   - *Why:* Direct `execl` replaces `pfwatch` in `com.jbboot`'s PID, which breaks `KeepAlive: {"SuccessfulExit": False}` supervision and pollutes `/var/mobile/jbboot.log` on failure. `posix_spawn` would require adding `l8reboot` to `device/launchdhook/lhook.deny` to guard against late-restarted `pfwatch` interposition, which violates the hard constraint *"Do not change lhook or the session guard"*. `fork()` + `execve()` avoids `lhook`'s `posix_spawn` interposition completely, passes an explicit clean `envp` (no `DYLD_INSERT_LIBRARIES`), keeps `pfwatch` alive on failure, leaves zero zombies/orphans, and lets `launchd` tear down `pfwatch` cleanly when `reboot3(RB2_USERREBOOT)` succeeds.
   - *Cost if wrong:* If Darwin's `Foundation` / `libdispatch` runtime ever complains about post-`fork` `execve` (unlikely because the child makes strictly async-signal-safe syscalls before `execve` and never calls Objective-C/Foundation/malloc), switching to `posix_spawn` is localized to one helper function in `pfwatch_reboot.h`.

6. **Hardening `kWatchLock` and `kWatchLog` in `device/photoforce/pfwatch.m`:**
   - *Call:* Open `kWatchLock` (`/private/var/tmp/liter8-pfwatch.lock`) with `O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC` so child `l8reboot` never inherits the exclusive `flock` fd and `/private/var/tmp` symlinks are rejected. Route all `pfwatch.log` opens (startup, `watch_log`, `ensure_repaired`, reboot-watch) through `pfwatch_open_safe_log_fd()` using `O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat` (`S_ISREG`, `st_uid == PFWATCH_ROOT_UID`, `st_nlink == 1`).
   - *Why:* `PFWATCH_REBOOT_WATCH.md` §1.3–1.4 identified that `pfwatch` runs as root (`uid 0`) while `/private/var/mobile` is owned by `mobile` (`501`) and `/private/var/tmp` is world-writable (`1777`); adding `O_CLOEXEC` is also mandatory once `pfwatch` forks children.
   - *Cost if wrong:* None; strictly closes a root-in-`/var/mobile` symlink/FIFO/hardlink bug and prevents lock inheritance.

7. **Pure-C header extraction (`device/photoforce/pfwatch_reboot.h`) + `PFWATCH_ALLOWED_UID = 501` default:**
   - *Call:* Extract reboot-request polling, validation, CommonCrypto `CC_SHA256` + `timingsafe_bcmp` verification, safe log opening, and `fork()`+`execve()`+`waitpid()` into pure-C `device/photoforce/pfwatch_reboot.h`, included in `pfwatch.m` after `#undef main`. Default `PFWATCH_ALLOWED_UID` to `501` (`mobile`, matching `l8_passcode_store.c:94` and `l8_acm.m:77`) rather than calling `getpwnam("mobile")` (which fails on macOS host tests and adds early-boot `opendirectoryd` IPC). Parameterize all paths/UIDs/intervals via compile-time macros (`PFWATCH_REQUEST_PATH`, `PFWATCH_PIN_PATH`, `PFWATCH_REBOOT_BIN`, `PFWATCH_LOG_PATH`, `PFWATCH_ALLOWED_UID`, `PFWATCH_ROOT_UID`, `PFWATCH_REQUIRE_ROOT_BIN`, `PFWATCH_REBOOT_POLL_NS`).
   - *Why:* Enables unprivileged macOS host testing in `Tests/pfwatch-reboot-watch-tests.py` with zero iOS SDK or Foundation dependencies, and matches `device/launchdhook/lhook_session.h` and `device/reboot/l8reboot.c`.
   - *Cost if wrong:* None.

8. **Rate-limiting invalid request logs & strict `unlink`-before-act fail-closed rule:**
   - *Call:* Absent request (`ENOENT`) logs nothing. If an invalid request exists (symlink, FIFO, directory, hardlink `st_nlink != 1`, wrong owner, group/other writable), `pfwatch` logs the reason, attempts `unlink(req_path)` to clear it (never unlinking a directory, only non-directories), and suppresses identical consecutive error logs if `unlink` fails so `pfwatch.log` cannot fill storage. If a valid request passes `fstat`, `pfwatch` calls `unlink(req_path)` **before** opening/verifying/executing `l8reboot`; if `unlink` fails (for any reason including `ENOENT`, `EPERM`, `EROFS`), `pfwatch` logs the error and **aborts without executing `l8reboot`**.
   - *Why:* Prevents infinite userspace-reboot loops across persistent `/private/var` Data storage and prevents log-flooding DoS.
   - *Cost if wrong:* None.

---

## 5. Component Specifications

### 5.1 `device/photoforce/pfwatch_reboot.h` & `device/photoforce/pfwatch.m`
- **Macros (all `#ifndef`-guarded):**
  - `PFWATCH_REQUEST_PATH`: `"/private/var/mobile/.liter8-reboot-request"`
  - `PFWATCH_PIN_PATH`: `"/private/var/root/.liter8/l8reboot.sha256"`
  - `PFWATCH_REBOOT_BIN`: `"/usr/local/bin/l8reboot"`
  - `PFWATCH_LOG_PATH`: `"/private/var/mobile/pfwatch.log"`
  - `PFWATCH_ALLOWED_UID`: `((uid_t)501)`
  - `PFWATCH_ROOT_UID`: `((uid_t)0)`
  - `PFWATCH_REQUIRE_ROOT_BIN`: `1`
  - `PFWATCH_REBOOT_POLL_NS`: `2000000000ULL` (2 seconds)
  - `PFWATCH_REBOOT_BIN_MAX_BYTES`: `(16ULL * 1024ULL * 1024ULL)` (16 MiB)
- **Pin validation:** `open(PFWATCH_PIN_PATH, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)` + `fstat`: `S_ISREG`, `st_nlink == 1`, `st_uid == PFWATCH_ROOT_UID` (when `PFWATCH_REQUIRE_ROOT_BIN`), `(st_mode & 07777) == 0600` (strictly no group/other bits), size `64` or `65` bytes, exact 64 lowercase hex `[0-9a-f]{64}` plus optional single `'\n'` at byte 64.
- **Binary validation:** `open(PFWATCH_REBOOT_BIN, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)` + `fstat`: `S_ISREG`, `st_nlink == 1`, `st_uid == PFWATCH_ROOT_UID` (when `PFWATCH_REQUIRE_ROOT_BIN`), `(st_mode & 07777) == 0755`, `0 < st_size <= PFWATCH_REBOOT_BIN_MAX_BYTES`. Stream open fd via `CC_SHA256_Init`/`Update`/`Final` (`<CommonCrypto/CommonDigest.h>`, in `libSystem`), confirm exact `st_size` bytes read, compare digest with `timingsafe_bcmp`.
- **Loop integration (`device/photoforce/pfwatch.m`):**
  - Place `#include "pfwatch_reboot.h"` **after** `#undef main`.
  - Initialize `pfwatch_reboot_state_t reboot_state = {0};` before `for (;;)`.
  - Inside `for (;;)`, after the PosterBoard repair block and before `usleep(...)`, call `pfwatch_reboot_poll_if_due(&reboot_state)` using `clock_gettime(CLOCK_MONOTONIC, &ts)`.
  - Keep `usleep(repaired ? 100000 : (failures < 50 ? 10000 : 500000));` untouched.
  - Keep `device/photoforce/pfruntimeprobe.ent` and `device/photoforce/build.sh` signing/entitlements untouched (only tighten `-Wextra -Werror` if `pfruntimeprobe.m` builds cleanly, otherwise keep `build.sh` flags compatible with `pfruntimeprobe.m`).

### 5.2 `device/rebootui/` (`l8rebootui.m`, `l8rebootui.plist`, `build.sh`)
- **`l8rebootui.plist`:**
  - `Filter -> Executables -> [ "Preferences" ]` only. Never `com.apple.Foundation`, never `SpringBoard`, never `coreauthd`.
- **`l8rebootui.m`:**
  - Compiled with `-fno-objc-arc -Wall -Wextra -Werror -O2`, linking **only `-framework Foundation`**.
  - Macro overrides for host self-tests (`LITER8_REBOOTUI_TEST`): `L8_REBOOTUI_REQUEST_PATH` (default `"/private/var/mobile/.liter8-reboot-request"`), test `progname` override.
  - Constructor (`__attribute__((constructor))`):
    1. Check `strcmp(l8_progname(), "Preferences") == 0`.
    2. Compute parent directory of `request_path` and check `access(parent_dir, W_OK | X_OK) == 0`.
    3. If either check fails: return immediately (complete no-op, no `objc_addLoadImageFunc`, no hooks, no allocations).
    4. Otherwise register `objc_addLoadImageFunc` (matching `"/GeneralSettingsUI.framework/"` and `"/Preferences.framework/"`) and schedule initial `l8_rebootui_install_if_ready()` on a serial dispatch queue.
  - Swizzle helper: exact `l8_encoding_letters` + `l8_swap_any` / `l8_swap_exact` pattern (`class_getInstanceMethod` + `method_setImplementation`, `pthread_mutex_t`, atomic acquire/release IMP storage, idempotent `current == replacement` check).
  - Row specifier:
    - Group specifier: `PSGroupCell` (`0`), identifier `@"L8_USERSPACE_REBOOT_GROUP"`.
    - Button specifier: `PSButtonCell` (`13`), name `@"Userspace Reboot"`, identifier `@"L8_USERSPACE_REBOOT"`, `enabled = @YES`, `target = self`, `buttonAction = @selector(l8_rebootRowAction:)`.
  - Confirm alert (`UIAlertControllerStyleAlert = 1`):
    - Title: `@"Userspace Reboot"`
    - Message: `@"The screen will go dark for about a minute while userspace restarts. Your jailbreak will stay active."`
    - Cancel action: `@"Cancel"` (`UIAlertActionStyleCancel = 1`, `handler:nil`).
    - Confirm action: `@"Userspace Reboot"` (`UIAlertActionStyleDestructive = 2`, writes request file atomically via `mkstemp` + `fchmod(0600)` + `write("1\n")` + `fsync` + `rename`, logs one line via `os_log`).
- **`build.sh`:**
  - Mirrors `device/localauthfix/build.sh`: supports `--host-test-only`, `plutil -lint l8rebootui.plist`, asserts `l8rebootui.plist` contains ONLY `Preferences` (and rejects `com.apple.Foundation`), builds fat `arm64`+`arm64e` with `-install_name /var/jb/usr/lib/TweakInject/l8rebootui.dylib`, signs with `"$LDID" -S -Icom.liter8.l8rebootui -Cadhoc l8rebootui.dylib`, verifies `arm64`+`arm64e`, `flags=0x2(adhoc)`, `Identifier=com.liter8.l8rebootui`, zero entitlements, no `get-task-allow`, no `task_for_pid-allow`, no `__interpose`, no `dynamic_lookup`, and no linkage to `UIKit`/`Preferences`/`GeneralSettingsUI`/`PreferencesUI`/`LocalAuthentication`.

### 5.3 Provisioning, Build Wiring, Tests, and Docs
- `.gitignore`: add `device/rebootui/l8rebootui.dylib`.
- `device/fetch_payloads.sh`: inside `wants tweaks`, build `( cd rebootui && ./build.sh ) || die "l8rebootui build failed"` and add `rebootui/l8rebootui` to the `for tweak in ...` staging loop.
- `device/sshrd_provision.sh`: add `payload/tweaks/TweakInject/l8rebootui.dylib:/mnt2/jb/usr/lib/TweakInject/l8rebootui.dylib:0755:-` and `payload/tweaks/TweakInject/l8rebootui.plist:/mnt2/jb/usr/lib/TweakInject/l8rebootui.plist:0644:-` to `TWEAK_SET` (giving automatic staging, readback hash-pinning, and `--check` verification).
- `Tests/pfwatch-reboot-watch-tests.py`: host-compiled pure-C unit tests covering valid request, symlink request, FIFO/dir/hardlink request, group-writable/world-writable request, wrong owner (via strict second binary), missing/malformed/wrong-mode pin file, SHA-256 mismatch, bin not root-owned, bin group-writable/wrong-mode, absent request (no action, zero logs), request removed before/after action, `unlink` failure fail-closed, child exit 0/1 reaping, `O_CLOEXEC` leak check, monotonic 2 s gating, `pfwatch.log` symlink rejection, and optional iPhoneOS SDK cross-compile of `device/photoforce/build.sh`.
- `Tests/l8rebootui-tests.py`: runs `device/rebootui/build.sh --host-test-only` (testing process/writability no-op gate, specifier append + idempotency, tap -> confirm alert -> cancel no-op -> confirm atomic request write) AND iPhoneOS SDK build test (honoring `LITER8_IOS_SDK`, asserting fat `arm64`+`arm64e`, `flags=0x2(adhoc)`, `Identifier=com.liter8.l8rebootui`, zero entitlements, no `get-task-allow`/`task_for_pid-allow`/`__interpose`, `plutil -lint` and exact `Preferences`-only filter plist).
- `Tests/l8reboot-provision-assert.sh`: extend to assert `device/rebootui/build.sh` syntax, `.gitignore` entry, `fetch_payloads.sh` `rebootui` build + staging, and `sshrd_provision.sh` `TWEAK_SET` entries for `l8rebootui.dylib` and `l8rebootui.plist`.
- `Makefile`: wire `Tests/pfwatch-reboot-watch-tests.py` and `Tests/l8rebootui-tests.py` into `integration:`.
- Docs:
  - `README.md`: one concise line under the semi-tethered note mentioning the Settings > General > Userspace Reboot row (when `lhook` injection is enabled) and its hardware-unverified status.
  - `device/README.md`: document `l8rebootui.dylib` (`device/rebootui/`, `Preferences`-only, requires `lhook` enabled per `SESSION_GUARD.md`) and `pfwatch`'s 2 s reboot-request watch duty.
  - `docs/runs/UNTETHERED_RUNBOOK.md`: add an operator-only **"Reboot from Settings"** step under Semi-tethered userspace reboot, explicitly documenting that the row appears only while `lhook` injection is enabled (`lhookctl enable` or `/var/jb/.lhook_autoenable`), plus numbered hardware-unverified items with smallest discriminating tests (row visible, tap shows alert, confirm reboots, no `CODESIGNING / Invalid page` kill, `pfwatch` still repairs PosterBoard after a userspace reboot).

---

## 6. Left to the Builder / Hardware-Unverified Boundary

- Exact internal helper decomposition inside `pfwatch_reboot.h` and `l8rebootui.m` (keeping each file clean, single-responsibility, and warning-free under `-Wall -Wextra -Werror`).
- Exact mock class structure inside `l8rebootui.m` `#ifdef LITER8_REBOOTUI_TEST` and exact unittest method naming beyond the required coverage cases.
- **Hardware-unverified boundary:** All live on-device behavior on `iPhone11,6` (`d331pap`, iOS `18.7.12` / `22H390`) remains **hardware-unverified** until an operator runs the discriminating tests in `docs/runs/UNTETHERED_RUNBOOK.md`.
