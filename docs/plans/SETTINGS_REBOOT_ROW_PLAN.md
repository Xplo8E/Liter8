# Settings "Userspace Reboot" Row + `pfwatch` Request-Watch Implementation Plan

- **Spec:** [`docs/superpowers/specs/2026-12-17-settings-reboot-row-design.md`](../superpowers/specs/2026-12-17-settings-reboot-row-design.md)
- **Research:** [`docs/research/SETTINGS_REBOOT_ROW.md`](../research/SETTINGS_REBOOT_ROW.md), [`docs/research/PFWATCH_REBOOT_WATCH.md`](../research/PFWATCH_REBOOT_WATCH.md)
- **Target:** iPhone XS Max (`iPhone11,6` / `d331pap`, A12 `T8020`, iOS 18.7.12 `22H390`, PPL without TXM). Profile stays `.experimental` and hardware-unverified.

## Global Constraints

1. **No new launchd job and no launchd-cache edits:** Do not modify `device/add_jbboot.py`, `device/patch_launchd_cache.py`, or `/System/Library/xpc/launchd.plist`.
2. **No `sudo` / `lhook` / `l8localauth` edits:** Do not touch `device/launchdhook/*`, `device/localauthfix/*`, or `sudoers`.
3. **Never call `reboot(2)` or `kill(1, SIGTERM)`:** Only `/usr/local/bin/l8reboot` performs `reboot3(RB2_USERREBOOT)`, and only as root.
4. **Preserve `pfwatch` PosterBoard behavior and `com.jbboot` supervision:** Keep `usleep(repaired ? 100000 : (failures < 50 ? 10000 : 500000))` unchanged; keep `device/photoforce/pfruntimeprobe.ent` unchanged; execute `l8reboot` via `fork()` + async-signal-safe `execve()` + `waitpid()` (never direct `execl`, `SIGCHLD` kept `SIG_DFL`, `O_CLOEXEC` on lock/log fds).
5. **Exact request & pin paths:** Request file `/private/var/mobile/.liter8-reboot-request` (regular file, `st_uid == 0 || st_uid == 501`, `(st_mode & 0022) == 0`, `st_nlink == 1`, `O_NOFOLLOW | O_NONBLOCK`, unlinked **before** acting and fail-closed if `unlink` fails). Pin file `/private/var/root/.liter8/l8reboot.sha256` (`0600`, root-owned, 64 lowercase hex + optional `\n`). Binary `/usr/local/bin/l8reboot` (`0755`, root-owned, `CC_SHA256` over open fd compared with `timingsafe_bcmp`).
6. **`l8rebootui.dylib` build & hook invariants:** Separate dylib at `device/rebootui/l8rebootui.dylib`, fat `arm64`+`arm64e`, `-fno-objc-arc -Wall -Wextra -Werror`, links **only** `-framework Foundation`, install name `/var/jb/usr/lib/TweakInject/l8rebootui.dylib`, ad-hoc signed via bundled `ldid` (`-S -Icom.liter8.l8rebootui -Cadhoc`, `flags=0x2(adhoc)`), zero entitlements, rejects `get-task-allow` / `task_for_pid-allow` / `__interpose` / `dynamic_lookup`. Filter `l8rebootui.plist` targets ONLY `Executables: [Preferences]` and passes `plutil -lint`. Uses only `class_getInstanceMethod` + `method_setImplementation` with exact ObjC type-encoding checks; constructor is a no-op (no hooks, no allocations) unless `progname == "Preferences"` and request parent dir is writable (`access(parent_dir, W_OK | X_OK) == 0`).
7. **Host-only testing:** Never run any device-mutating commands. Never report hardware verification.

---

### Task 1: Add reboot-request watch duty to `pfwatch` + host unit tests

**Files:**
- Create: `device/photoforce/pfwatch_reboot.h`
- Modify: `device/photoforce/pfwatch.m`
- Create: `Tests/pfwatch-reboot-watch-tests.py`

**Requirements:**
1. Create pure-C header `device/photoforce/pfwatch_reboot.h` (no `Foundation`, no Objective-C, no `ptrauth.h`) providing:
   - `#ifndef`-guarded compile-time macros:
     - `PFWATCH_REQUEST_PATH` (`"/private/var/mobile/.liter8-reboot-request"`)
     - `PFWATCH_PIN_PATH` (`"/private/var/root/.liter8/l8reboot.sha256"`)
     - `PFWATCH_REBOOT_BIN` (`"/usr/local/bin/l8reboot"`)
     - `PFWATCH_LOG_PATH` (`"/private/var/mobile/pfwatch.log"`)
     - `PFWATCH_ALLOWED_UID` (`((uid_t)501)`)
     - `PFWATCH_ROOT_UID` (`((uid_t)0)`)
     - `PFWATCH_REQUIRE_ROOT_BIN` (`1`)
     - `PFWATCH_REBOOT_POLL_NS` (`2000000000ULL`)
     - `PFWATCH_REBOOT_BIN_MAX_BYTES` (`(16ULL * 1024ULL * 1024ULL)`)
   - `pfwatch_open_safe_log_fd(void)`: opens `PFWATCH_LOG_PATH` with `O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` (mode `0644`), `fstat`s and verifies `S_ISREG(st.st_mode)`, `st.st_uid == PFWATCH_ROOT_UID`, `st.st_nlink == 1` (closes and returns `-1` if any check fails).
   - `pfwatch_reboot_logf(const char *fmt, ...)`: formats into a stack buffer and writes to `pfwatch_open_safe_log_fd()`.
   - `pfwatch_reboot_state_t` struct holding `uint64_t last_poll_ns; bool has_polled; int last_invalid_code;` (to rate-limit identical consecutive invalid-request log lines if `unlink` fails on an unremovable invalid entry).
   - `pfwatch_reboot_check_once(pfwatch_reboot_state_t *state)` returning a small status enum/int (e.g., `PFWATCH_REBOOT_NONE = 0`, `PFWATCH_REBOOT_EXECUTED = 1`, `PFWATCH_REBOOT_REJECTED = -1`, `PFWATCH_REBOOT_EXEC_FAILED = -2`):
     1. Open `PFWATCH_REQUEST_PATH` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`. If `errno == ENOENT`, reset `state->last_invalid_code = 0` and return `PFWATCH_REBOOT_NONE` with **zero log lines**. If `open` fails for any other reason (e.g. `ELOOP` symlink, `EACCES`), log (rate-limited by error code), attempt `unlink(PFWATCH_REQUEST_PATH)` (when `errno == ELOOP` or non-directory), and return `PFWATCH_REBOOT_REJECTED`.
     2. Call `fstat(req_fd, &req_st)`. Verify `S_ISREG(req_st.st_mode)`, `req_st.st_nlink == 1`, `(req_st.st_mode & (S_IWGRP | S_IWOTH)) == 0`, and `(req_st.st_uid == PFWATCH_ROOT_UID || req_st.st_uid == PFWATCH_ALLOWED_UID)`. On failure: close `req_fd`, log reason (rate-limited), attempt `unlink(PFWATCH_REQUEST_PATH)` if `!S_ISDIR(req_st.st_mode)`, return `PFWATCH_REBOOT_REJECTED`.
     3. **Unlink BEFORE acting:** Call `unlink(PFWATCH_REQUEST_PATH)` and close `req_fd`. If `unlink` fails (`!= 0`), log failure and **abort immediately** (return `PFWATCH_REBOOT_REJECTED`) without touching `l8reboot` so a persistent request can never loop.
     4. Open & `fstat` `PFWATCH_PIN_PATH` (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`): require `S_ISREG`, `st_nlink == 1`, `(!PFWATCH_REQUIRE_ROOT_BIN || st_uid == PFWATCH_ROOT_UID)`, `(st_mode & 07777) == 0600`, `st_size == 64 || st_size == 65`. Read full content (up to 66 bytes, `EINTR`-safe), require exact 64 lowercase hex `[0-9a-f]` + optional single `'\n'`, decode into `uint8_t expected[CC_SHA256_DIGEST_LENGTH]`. On failure, log and return `PFWATCH_REBOOT_REJECTED`.
     5. Open & `fstat` `PFWATCH_REBOOT_BIN` (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`): require `S_ISREG`, `st_nlink == 1`, `(!PFWATCH_REQUIRE_ROOT_BIN || st_uid == PFWATCH_ROOT_UID)`, `(st_mode & 07777) == 0755`, `st_size > 0 && (uint64_t)st_size <= PFWATCH_REBOOT_BIN_MAX_BYTES`. Stream bytes from that same open `bin_fd` into `CC_SHA256_Init`/`Update`/`Final` (`<CommonCrypto/CommonDigest.h>`), verify `total_read == (uint64_t)bin_st.st_size`, compare with `timingsafe_bcmp(actual, expected, CC_SHA256_DIGEST_LENGTH) == 0`, close `bin_fd`. On failure, log and return `PFWATCH_REBOOT_REJECTED`.
     6. Execute `PFWATCH_REBOOT_BIN`: call `fflush(NULL)`, open a safe log fd (or `-1`) before `fork()`, call `fork()`. In the child (strictly async-signal-safe calls only!): open `/dev/null` (`O_RDONLY`) -> `dup2` to `STDIN_FILENO`; `dup2` log fd (or `/dev/null` `O_WRONLY`) to `STDOUT_FILENO` and `STDERR_FILENO`; close extra fds; call `execve(PFWATCH_REBOOT_BIN, argv, envp)` with `argv = {"l8reboot", NULL}` and `envp = {"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", NULL}`; `_exit(127)` on failure. In the parent: close pre-opened log fd, loop `waitpid(child, &status, 0)` retrying `EINTR`, log exit/signal status, return `PFWATCH_REBOOT_EXECUTED` if exited 0 else `PFWATCH_REBOOT_EXEC_FAILED`.
   - `pfwatch_reboot_poll_at(pfwatch_reboot_state_t *state, uint64_t now_ns)` and `pfwatch_reboot_poll_if_due(pfwatch_reboot_state_t *state)` using `clock_gettime(CLOCK_MONOTONIC, &ts)`.
   - Never call `reboot(2)` or `kill(1, SIGTERM)`.
2. Integrate into `device/photoforce/pfwatch.m`:
   - Place `#include "pfwatch_reboot.h"` **after** `#undef main`.
   - Open `kWatchLock` with `O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC`.
   - Route `kWatchLog` opens in `ensure_repaired`, `watch_log`, and `main` through `pfwatch_open_safe_log_fd()`.
   - Initialize `pfwatch_reboot_state_t reboot_state = {0};` before `for (;;)` and call `pfwatch_reboot_poll_if_due(&reboot_state);` inside `for (;;)` after the PosterBoard repair block and before `usleep(...)`.
   - Keep `usleep(repaired ? 100000 : (failures < 50 ? 10000 : 500000));` completely unchanged.
   - Do **not** modify `device/photoforce/pfruntimeprobe.ent`.
3. Create `Tests/pfwatch-reboot-watch-tests.py` compiling a small C harness against `device/photoforce/pfwatch_reboot.h` with `xcrun clang -Wall -Wextra -Werror -O2` (two compiled binaries: one matching `os.getuid()`, one strict with `PFWATCH_ALLOWED_UID=99999`, `PFWATCH_ROOT_UID=0`, `PFWATCH_REQUIRE_ROOT_BIN=1`):
   - Test cases:
     1. Absent request -> returns `NONE`, zero log file / zero log lines, binary not executed ("existing behavior unchanged when no request").
     2. Valid request (`0600` and `0644`) + valid pin (`0600`, 64-hex+`\n`) + valid binary (`0755`, matching sha256) -> request unlinked BEFORE binary runs (verified by the mock binary checking request file absence!), binary executed with exact `argv[0] == "l8reboot"`, `argc == 1`, no extra fds leaked (`O_CLOEXEC`), exit 0 logged.
     3. Symlink request -> rejected, symlink unlinked, binary not executed.
     4. Group-writable (`0660` / `0620`) and world-writable (`0646` / `0666`) request -> rejected, unlinked, binary not executed.
     5. Hardlinked request (`st_nlink == 2`) and FIFO/directory request -> rejected, binary not executed.
     6. Wrong request owner (via strict binary) -> rejected, binary not executed.
     7. Missing pin file, malformed pin (uppercase / short / bad char), wrong pin mode (`0644`) -> request still unlinked (one-shot), binary not executed.
     8. Binary SHA-256 mismatch -> request unlinked, binary not executed.
     9. Binary not root-owned (via strict binary) -> rejected, binary not executed.
     10. Binary group-writable (`0775`) / wrong mode (`0644`, `0777`) / symlink binary -> rejected, binary not executed.
     11. Child exiting non-zero -> parent returns cleanly, reaps child, logs non-zero exit.
     12. Monotonic 2-second polling gate (`pfwatch_reboot_poll_at`) skips checks before `2s` elapsed and runs once `>= 2s` elapsed.
     13. `pfwatch.log` symlink refusal (`pfwatch_open_safe_log_fd` refuses to write through a symlink).
     14. Source scan asserting `pfwatch_reboot.h` and `pfwatch.m` never call `reboot(` or `kill(1,` and `pfwatch.m` keeps `usleep(repaired ? 100000 : (failures < 50 ? 10000 : 500000))`.
     15. Optional iPhoneOS SDK cross-compile test of `device/photoforce/build.sh` (honoring `LITER8_IOS_SDK`, skipping cleanly if SDK absent): verifies `pfwatch` and `pfruntimeprobe` are fat `arm64`+`arm64e`, `flags=0x2(adhoc)`, `codesign -v`, and `pfruntimeprobe.ent` unchanged.

**Verification:**
- `python3 Tests/pfwatch-reboot-watch-tests.py` exits 0 with all tests passing and pristine output.

---

### Task 2: Implement `Preferences`-only `l8rebootui.dylib` tweak + host/SDK tests

**Files:**
- Create: `device/rebootui/l8rebootui.m`
- Create: `device/rebootui/l8rebootui.plist`
- Create: `device/rebootui/build.sh`
- Create: `Tests/l8rebootui-tests.py`

**Requirements:**
1. Create `device/rebootui/l8rebootui.plist`:
   - Valid Apple XML plist with `Filter -> Executables -> [ "Preferences" ]` ONLY (never `com.apple.Foundation`, never `SpringBoard`, never `coreauthd`).
2. Create `device/rebootui/l8rebootui.m`:
   - Compiled with `-fno-objc-arc -Wall -Wextra -Werror -O2`, linking **only `-framework Foundation`** (zero `UIKit`, `Preferences`, `GeneralSettingsUI`, or `PreferencesUI` linkage).
   - Compile-time macro `L8_REBOOTUI_REQUEST_PATH` defaulting to `"/private/var/mobile/.liter8-reboot-request"` (and `L8_REBOOTUI_REQUEST_PATH` env override ONLY under `#ifdef LITER8_REBOOTUI_TEST`, verified absent from production dylib strings).
   - Process-name helper (`l8_progname()`, overridable ONLY under `#ifdef LITER8_REBOOTUI_TEST`) and parent-dir writability check (`l8_parent_dir_writable(const char *path)` using stack buffer + `access(dir, W_OK | X_OK) == 0`).
   - Constructor (`__attribute__((constructor))`):
     - If `strcmp(l8_progname(), "Preferences") != 0`: return immediately (zero hooks, zero allocations, zero logs).
     - If `!l8_parent_dir_writable(request_path)`: emit one static `os_log_error` line (zero heap allocation, no `objc_addLoadImageFunc`, no hooks) and return immediately.
     - Otherwise register `objc_addLoadImageFunc` watching `"/GeneralSettingsUI.framework/"` and `"/Preferences.framework/"` (pure C Mach-O `LC_ID_DYLIB` scan, safe under `-fno-objc-arc`) and dispatch `l8_rebootui_install_if_ready()` on a serial queue.
   - Swizzle helper mirroring `device/localauthfix/l8_hooking.h`: `l8_encoding_letters`, `l8_swap_any`, `l8_swap_exact` using `class_getInstanceMethod` + `method_setImplementation`, `pthread_mutex_t`, atomic acquire/release IMP storage, idempotent `current == replacement` check. Never use `__interpose` or inline patching.
   - Hooks on `PSGGeneralController` (resolved via `objc_lookUpClass("PSGGeneralController")`):
     - `specifiers` (`"@@:"`, 2 args, `l8_swap_exact`): calls `orig`; if `orig == nil` or already contains a specifier with `[[s identifier] isEqualToString:@"L8_USERSPACE_REBOOT"]`, returns `orig`. Otherwise constructs `groupSpec` (`PSGroupCell = 0`, ID `@"L8_USERSPACE_REBOOT_GROUP"`) and `buttonSpec` (`PSButtonCell = 13`, name `@"Userspace Reboot"`, ID `@"L8_USERSPACE_REBOOT"`, `enabled = @YES`, `target = self`, `buttonAction = @selector(l8_rebootRowAction:)`) via `objc_lookUpClass("PSSpecifier")`, copies `orig` via `mutableCopy`, appends both, updates `_specifiers` ivar on `self` (via `class_getInstanceVariable` with proper retain/release under `-fno-objc-arc`, returning autoreleased result).
     - `tableView:didSelectRowAtIndexPath:` (`"v@:@@"`, 4 args, `l8_swap_exact`): only when `[self isKindOfClass:gGeneralClass]` and `indexPath != nil`, calls `[self specifierAtIndexPath:indexPath]`; if its `identifier` is `@"L8_USERSPACE_REBOOT"`, deselects the row (`[tableView deselectRowAtIndexPath:indexPath animated:YES]`), presents the confirm alert on `self`, and returns without calling `orig`. All other controllers/rows forward directly to `orig`.
     - `performButtonActionForSpecifier:` (`{"B@:@", "c@:@"}`, 3 args, `l8_swap_any`): only when `[self isKindOfClass:gGeneralClass]` and `[[spec identifier] isEqualToString:@"L8_USERSPACE_REBOOT"]`, presents the confirm alert on `self` and returns `YES` without calling `orig`. All other calls forward directly to `orig`.
   - Confirm alert (`l8_present_reboot_alert(id controller)`):
     - If `[controller presentedViewController] != nil`, return without double-presenting.
     - Dynamically resolve `UIAlertController` and `UIAlertAction` via `objc_lookUpClass`.
     - Title: `@"Userspace Reboot"`
     - Message: `@"The screen will go dark for about a minute while userspace restarts. Your jailbreak will stay active."`
     - `preferredStyle = 1` (`UIAlertControllerStyleAlert`).
     - Action 1: `@"Cancel"`, style `1` (`UIAlertActionStyleCancel`), handler `nil` (does nothing).
     - Action 2: `@"Userspace Reboot"`, style `2` (`UIAlertActionStyleDestructive`), handler writes the request file atomically (`mkstemp` in the same parent dir, `fchmod(fd, 0600)`, writes `"1\n"`, `fsync(fd)`, `close(fd)`, `rename(tmp, req_path)`; unlinks `tmp` on error) and logs one line via `os_log`.
   - Include `#ifdef LITER8_REBOOTUI_TEST` host self-test `main()` inside `device/rebootui/l8rebootui.m` (matching `device/localauthfix/l8localauth.m`) that defines mock `PSGGeneralController`, `PSListController`, `PSSpecifier`, `UIAlertController`, `UIAlertAction`, and `UITableView` classes and verifies:
     1. Non-`Preferences` process -> no hooks installed, no request written.
     2. Unwritable parent directory -> no hooks installed, no request written.
     3. `Preferences` + writable parent dir -> hooks installed on `PSGGeneralController`; `-specifiers` appends group + `"Userspace Reboot"` row from an immutable `NSArray` and is idempotent on repeat calls.
     4. Unrelated `PSListController` subclass and unrelated rows in `PSGGeneralController` pass through untouched to `orig`.
     5. Tapping `"Userspace Reboot"` via `tableView:didSelectRowAtIndexPath:` (and via `performButtonActionForSpecifier:`) deselects row and presents `UIAlertController` with expected title/message/Cancel/Confirm actions.
     6. Invoking Cancel handler does NOT create the request file.
     7. Invoking Confirm handler atomically creates the request file with mode `0600`, content `"1\n"`, and leaves no leftover temp files.
3. Create executable `device/rebootui/build.sh` (`chmod +x`), mirroring `device/localauthfix/build.sh`:
   - Supports `--host-test-only` (compiles and runs `LITER8_REBOOTUI_TEST` with `xcrun clang -DLITER8_REBOOTUI_TEST -fno-objc-arc -Wall -Wextra -Werror -O2 -framework Foundation l8rebootui.m`).
   - Runs `plutil -lint l8rebootui.plist`, asserts filter targets ONLY `Preferences` (rejects `com.apple.Foundation` and any other executable).
   - Builds fat `arm64`+`arm64e` dylib with `-miphoneos-version-min=15.0 -O2 -fno-objc-arc -Wall -Wextra -Werror -dynamiclib -Wl,-not_for_dyld_shared_cache -install_name /var/jb/usr/lib/TweakInject/l8rebootui.dylib -framework Foundation`.
   - Signs with bundled `ldid` (`-S -Icom.liter8.l8rebootui -Cadhoc l8rebootui.dylib`).
   - Verifies: `arm64`+`arm64e` slices, exact `install_name`, `otool -L` has NO `UIKit`/`Preferences`/`GeneralSettingsUI`/`PreferencesUI`/`LocalAuthentication`, `nm -m` has NO `dynamically looked up`, `otool -l` has NO `__interpose`, `strings -a` has NO `L8_REBOOTUI_REQUEST_PATH`, zero entitlements (`ldid -e` empty, no `get-task-allow`, no `task_for_pid-allow`), `flags=0x2(adhoc)`, `Identifier=com.liter8.l8rebootui`, and `codesign -v`.
4. Create `Tests/l8rebootui-tests.py`:
   - Runs `bash device/rebootui/build.sh --host-test-only` and verifies exit 0.
   - Validates `device/rebootui/l8rebootui.plist` via `plutil -lint` and `plistlib` (`{"Filter": {"Executables": ["Preferences"]}}` exact equality).
   - Scans `device/rebootui/l8rebootui.m` to assert no `reboot(`, no `kill(`, no `__interpose`.
   - iPhoneOS SDK cross-compile test (honoring `LITER8_IOS_SDK`, skipping cleanly if SDK unavailable): stages `device/rebootui/` + `tools/ldid_macosx_arm64` in a temp dir, runs `build.sh`, and asserts fat `arm64`+`arm64e`, `flags=0x2(adhoc)`, `Identifier=com.liter8.l8rebootui`, `codesign -v`, zero entitlements on both thinned slices, no `get-task-allow`/`task_for_pid-allow`/`__interpose`, exact `install_name`, and no `UIKit`/`Preferences` linkage.

**Verification:**
- `bash device/rebootui/build.sh --host-test-only` exits 0.
- `python3 Tests/l8rebootui-tests.py` exits 0 with all tests passing and pristine output.

---

### Task 3: Wire `l8rebootui` into payload build, SSHRD provisioning, `Makefile`, and structural tests

**Files:**
- Modify: `.gitignore`
- Modify: `device/fetch_payloads.sh`
- Modify: `device/sshrd_provision.sh`
- Modify: `Makefile`
- Modify: `Tests/l8reboot-provision-assert.sh`

**Requirements:**
1. `.gitignore`: add `device/rebootui/l8rebootui.dylib` beside the other built TweakInject dylibs.
2. `device/fetch_payloads.sh`:
   - Inside `if [ "$EK_FETCHED" = 1 ]; then` (under `wants tweaks`), add `( cd rebootui && ./build.sh ) || die "l8rebootui build failed"` alongside `localauthfix`, `personafix`, etc.
   - Add `rebootui/l8rebootui` to the `for tweak in ...` staging loop so `l8rebootui.dylib` and `l8rebootui.plist` are copied into `$STAGE/TweakInject/`, `plutil -lint`ed, and `otool -D` checked for `/var/jb/usr/lib/TweakInject/l8rebootui.dylib`.
3. `device/sshrd_provision.sh`:
   - Add to `TWEAK_SET`:
     ```text
     payload/tweaks/TweakInject/l8rebootui.dylib:/mnt2/jb/usr/lib/TweakInject/l8rebootui.dylib:0755:-
     payload/tweaks/TweakInject/l8rebootui.plist:/mnt2/jb/usr/lib/TweakInject/l8rebootui.plist:0644:-
     ```
   - Verify that `TWEAK_SET` automatically drives both installation (with readback hash verification) and `--check` reporting in `device/sshrd_provision.sh`.
4. `Makefile`:
   - Under `integration:`, add `python3 Tests/pfwatch-reboot-watch-tests.py` and `python3 Tests/l8rebootui-tests.py` beside `python3 Tests/l8reboot-tests.py` and `bash Tests/l8reboot-provision-assert.sh`.
5. `Tests/l8reboot-provision-assert.sh`:
   - Add `sh -n device/rebootui/build.sh` syntax check.
   - Assert `.gitignore` ignores `device/rebootui/l8rebootui.dylib`.
   - Assert `device/fetch_payloads.sh` builds `cd rebootui && ./build.sh` and stages `rebootui/l8rebootui` inside the `tweaks` section.
   - Assert `device/sshrd_provision.sh` `TWEAK_SET` includes both `l8rebootui.dylib` (`0755`) and `l8rebootui.plist` (`0644`), and that `TWEAK_SET` is iterated in the `verify` / `--check` path.

**Verification:**
- `bash Tests/l8reboot-provision-assert.sh` exits 0 with all checks passing.
- `python3 Tests/provision-guards-tests.py` exits 0 (ensuring `TWEAK_SET` additions did not break any existing provisioning guard test!).

---

### Task 4: Document Settings "Userspace Reboot" row and hardware-unverified runbook steps

**Files:**
- Modify: `README.md`
- Modify: `device/README.md`
- Modify: `docs/runs/UNTETHERED_RUNBOOK.md`

**Requirements:**
1. `README.md`:
   - Add one concise sentence under the semi-tethered note (line 17 or line 171) noting that when `lhook` injection is enabled, **Settings > General > Userspace Reboot** (`l8rebootui.dylib` + `pfwatch`) also triggers a userspace reboot on device (hardware-unverified). Do not promote `d331pap` or alter unrelated sections.
2. `device/README.md`:
   - Document `l8rebootui.dylib` (`device/rebootui/`, `Preferences`-only TweakInject filter, `com.liter8.l8rebootui`, zero entitlements, `method_setImplementation` only, appears only while `lhook` injection is enabled via `lhookctl enable` or `/var/jb/.lhook_autoenable` per `device/launchdhook/SESSION_GUARD.md`) and `pfwatch`'s 2-second `/private/var/mobile/.liter8-reboot-request` watch duty (validates request ownership/mode/regular-file, unlinks before acting, verifies `/usr/local/bin/l8reboot` SHA-256 against `/private/var/root/.liter8/l8reboot.sha256`, forks/execs without shell or PATH lookup, preserves PosterBoard supervision). Clearly mark hardware-unverified.
3. `docs/runs/UNTETHERED_RUNBOOK.md`:
   - Under `### Semi-tethered userspace reboot (right after Step 15)`, add a new operator-only step **"4. Reboot from Settings (no Mac, RP2350, or terminal)"** explaining:
     - Requires `lhook` injection active (`lhookctl enable` or `/var/jb/.lhook_autoenable` per `SESSION_GUARD.md`).
     - Open **Settings > General > Userspace Reboot**, confirm the alert, wait ~1 minute while userspace restarts.
     - Note that `touch /private/var/mobile/.liter8-reboot-request` (owned by `mobile` or `root`, mode `0600`/`0644`) also triggers `pfwatch` independently without UI injection.
   - Under `## Hardware-unverified`, add numbered items with smallest discriminating tests covering:
     - `l8rebootui.dylib` loading in `Preferences` on `22H390` without `CODESIGNING / Invalid page`, and `"Userspace Reboot"` row visible in **Settings > General** (including whether `Preferences` Seatbelt permits `access("/private/var/mobile", W_OK | X_OK)` and atomic write to `/private/var/mobile/.liter8-reboot-request`).
     - Tapping `"Userspace Reboot"` shows the confirm alert, **Cancel** does nothing, and **Confirm** writes `/private/var/mobile/.liter8-reboot-request` and triggers `pfwatch` -> `/usr/local/bin/l8reboot` userspace reboot.
     - `pfwatch` still repairs `PosterBoard` (`ensure exit 0` in `/var/mobile/pfwatch.log`) both before and after a userspace reboot triggered via `.liter8-reboot-request`.

**Verification:**
- `bash Tests/l8reboot-provision-assert.sh` exits 0.
- `git diff --check` exits 0 (no trailing whitespace or conflict markers).
