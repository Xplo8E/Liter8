# `pfwatch` One-Shot Userspace Reboot-Request Watch Integration Research

Status: **research**. Target hardware & firmware framing: **iPhone XS Max (`iPhone11,6` / `d331pap`, A12 `t8020`, chip `0x8020`, board `0x1A`) on iOS 18.7.12 (`22H390`)**, kernel `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020`, PPL (`PMAP_CS`) without TXM/SPTM ([`Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L963`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L963), [`Sources/Liter8Core/Profiles/FirmwareProfile.swift#L124-L164`](../../Sources/Liter8Core/Profiles/FirmwareProfile.swift#L124-L164)).

Profile `iphone11,6-d331pap-22H390` is **`.experimental` in `DeviceWorkflowRegistry`**; the maintainer reports `iPhone11,6` / `d331pap` on `22H390` as hardware-tested on `main` (erase restore, normal boot, reboot, and `--with-sep`), with no device-run record yet under `docs/runs/`, and **the userspace-reboot path (`reboot3(RB2_USERREBOOT)`, `/usr/local/bin/l8reboot`, post-userspace-reboot `com.jbboot` / `pfwatch`) remains hardware-unverified on `d331pap`** ([`docs/research/UNTETHERED_USERSPACE_REBOOT.md#L1-L6`](UNTETHERED_USERSPACE_REBOOT.md#L1-L6), [`docs/runs/UNTETHERED_RUNBOOK.md#L248-L350`](../runs/UNTETHERED_RUNBOOK.md#L248-L350)). Earlier `pfwatch` / `pfruntimeprobe` / `jbboot.sh` runtime measurements on iOS 27 `iPhone12,1` (`n104ap`) are contrasted as **measured on `n104`, UNVERIFIED on `d331`**.

All repository claims below are grounded in inspected files in this checkout and installed `iPhoneOS27.0.sdk` / `MacOSX27.0.sdk` headers. Any on-device runtime behavior not executed on `d331pap` (`22H390`) is explicitly marked **UNVERIFIED**.

---

## Executive Summary

Adding a one-shot reboot-request watcher (`/private/var/mobile/.liter8-reboot-request` -> `/usr/local/bin/l8reboot`) to `pfwatch` fits cleanly into the existing `com.jbboot` watcher if five invariants are preserved:

1. **Preserve the PosterBoard polling cadence:** Keep the existing `usleep(repaired ? 100000 : (failures < 50 ? 10000 : 500000))` loop in `device/photoforce/pfwatch.m:115` untouched, and gate reboot-request checks with a monotonic timestamp (`clock_gettime(CLOCK_MONOTONIC, &ts)`) at `>= 2_000_000_000ULL` ns (~2 s).
2. **Close existing root-in-`/var/mobile` and `/var/tmp` file-safety gaps:** `pfwatch` runs as **root (uid 0)** under `com.jbboot` (`device/add_jbboot.py:48-62`), while `/private/var/mobile` is owned by `mobile` (`uid 501`) and `/private/var/tmp` is world-writable (`1777`). Both `kWatchLog` (`/private/var/mobile/pfwatch.log`, currently opened with `fopen("a")` / `open` without `O_NOFOLLOW`) and `kWatchLock` (`/private/var/tmp/liter8-pfwatch.lock`, currently opened without `O_NOFOLLOW | O_CLOEXEC`) should move to `O_NOFOLLOW | O_CLOEXEC` + `fstat` verification.
3. **Validate request, unlink BEFORE acting, then SHA-256-verify `/usr/local/bin/l8reboot`:** Open `.liter8-reboot-request` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `fstat` (`S_ISREG`, `uid == 0 || uid == 501`, `(st_mode & 0022) == 0`, `st_nlink == 1`), and **`unlink` before executing anything** (failing closed if `unlink` fails) so a persistent request on `/private/var` cannot cause an infinite userspace-reboot loop. Then `open`/`fstat` `/private/var/root/.liter8/l8reboot.sha256` (`S_ISREG`, `uid 0`, `0600`, exact 64 lowercase hex + `\n` = 65 bytes per `device/sshrd_provision.sh:1878,2623`) and `/usr/local/bin/l8reboot` (`S_ISREG`, `uid 0`, mode `0755`, streaming `CC_SHA256` over the open fd, constant-time `timingsafe_bcmp`).
4. **Never use direct `execl` in `pfwatch`:** Direct `execl` destroys `pfwatch`'s `com.jbboot` PID; under `KeepAlive: {"SuccessfulExit": False}` (`device/add_jbboot.py:56`), `l8reboot` exiting `1` forces `launchd` to re-run all of `jbboot.sh` (polluting `/var/mobile/jbboot.log` and re-running `l8boot`), while an unexpected exit `0` drops PosterBoard supervision permanently. Instead, spawn `/usr/local/bin/l8reboot` as a child and synchronously `waitpid()` (`EINTR`-safe, `SIGCHLD` kept `SIG_DFL`) — analyzing `fork()` + `execve()` vs `posix_spawn()` (`fexecve` does **not** exist on iOS or macOS).
5. **Keep reboot-watch logic in pure C with compile-time macro overrides:** Isolate the logic into a pure C header/module (no `Foundation`, `pfruntimeprobe.m`, or `ptrauth.h`) parameterized by `PFWATCH_REQUEST_PATH`, `PFWATCH_PIN_PATH`, `PFWATCH_REBOOT_BIN`, `PFWATCH_LOG_PATH`, `PFWATCH_ALLOWED_UID`, `PFWATCH_REQUIRE_ROOT_BIN`, and `PFWATCH_ROOT_UID` so `Tests/pfwatch-reboot-watch-tests.py` can compile and run natively on macOS with `xcrun clang` without root or an iOS SDK.

---

## 1. Exact Integration Points in `device/photoforce/pfwatch.m` & Launch Supervision

### 1.1 Source Structure, Build Recipe, and Entitlements

| File | Current Role & Relevant Details | Exact Citation |
| --- | --- | --- |
| `device/photoforce/pfwatch.m` | Defines `main` as `pfruntimeprobe_entry`, `#include "pfruntimeprobe.m"`, `#undef main`, then implements `posterboard_pid`, `ensure_repaired`, `watch_log`, and `main` loop. | `device/photoforce/pfwatch.m:4-117` |
| `device/photoforce/pfruntimeprobe.m` | Imports `<Foundation/Foundation.h>`, `<mach/mach.h>`, `<objc/runtime.h>`, `<ptrauth.h>`, uses `@autoreleasepool`, `dlopen(PosterFoundation)`, `dispatch_once` via `PFPosterPathURLResourceValues()`, `NSURL`, `NSDictionary`, `task_for_pid`, `mach_vm_read_overwrite`, `mach_vm_write`. Supports iOS 18 (`object == once - 8`) and iOS 27 (`object == once + 8`) slot adjacency. | `device/photoforce/pfruntimeprobe.m:7-38,65,221-350` |
| `device/photoforce/build.sh` | Compiles `pfruntimeprobe.m` and `pfwatch.m` separately (`-arch arm64 -arch arm64e -miphoneos-version-min=15.0 -O2 -Wall -framework Foundation`) and signs **both** with `pfruntimeprobe.ent` via `"$LDID" -Spfruntimeprobe.ent -Cadhoc`. Note: currently uses `-Wall` (not `-Wextra -Werror`). | `device/photoforce/build.sh:17-30` |
| `device/photoforce/pfruntimeprobe.ent` | Grants `com.apple.system-task-ports`, `com.apple.system-task-ports.control`, `platform-application`, and `task_for_pid-allow`. Does **not** carry `com.apple.private.xpc.launchd.userspace-reboot` or `com.apple.private.security.no-sandbox`. | `device/photoforce/pfruntimeprobe.ent:4-13` |
| `device/reboot/l8reboot.entitlements` & `device/reboot/build.sh` | Grants `l8reboot` (`com.liter8.l8reboot`) only `com.apple.private.xpc.launchd.userspace-reboot` and `platform-application`; `build.sh` explicitly forbids `get-task-allow`, `task_for_pid-allow`, and `__interpose`. | `device/reboot/l8reboot.entitlements:5-6`, `device/reboot/build.sh:20,39-53` |

**Design consequence of shared `pfruntimeprobe.ent`:** Because `device/photoforce/build.sh:25` applies `pfruntimeprobe.ent` to both `pfruntimeprobe` and `pfwatch`, `pfwatch` intentionally lacks `com.apple.private.xpc.launchd.userspace-reboot` and **must not** call `reboot3(RB2_USERREBOOT)` directly (adding that entitlement to `pfruntimeprobe.ent` would grant `userspace-reboot` to `/var/jb/usr/bin/pfruntimeprobe` as well, mixing `task_for_pid-allow` with `userspace-reboot`). Keeping `pfruntimeprobe.ent` unchanged also preserves `22H390` PPL acceptance under `KernelPPLRestrictedEntitlementsResolver` (`Sources/Liter8Core/Profiles/FirmwareProfile.swift:144-152`).

**Macro hygiene:** In `device/photoforce/pfwatch.m:4-6`, any new `#include` directives or helper definitions for reboot watching **must** appear **after** `#undef main` (`pfwatch.m:6`) and must avoid colliding with identifiers in `pfruntimeprobe.m` (`kPFPath`, `read_remote`, `dump_words`, `apply_remote_mutation`, etc.).

### 1.2 Main Loop Cadence & Monotonic 2-Second Polling

In `device/photoforce/pfwatch.m:99-116`:
```objc
pid_t target = 0;
BOOL repaired = NO;
unsigned failures = 0;
for (;;) {
    if (target > 1 && kill(target, 0) != 0) {
        target = 0;
        repaired = NO;
        failures = 0;
    }
    if (target == 0) target = posterboard_pid();
    if (target > 1 && !repaired) {
        int result = ensure_repaired(target);
        watch_log(target, result);
        repaired = result == 0;
        failures = repaired ? 0 : failures + 1;
    }
    usleep(repaired ? 100000 : (failures < 50 ? 10000 : 500000));
}
```

The loop has three intentional sleep cadences at `device/photoforce/pfwatch.m:115`:

| State | `usleep` Duration | Purpose |
| --- | --- | --- |
| `!repaired && failures < 50` | `10000` µs (10 ms) | Fast polling at boot / immediately after PosterBoard launch or respawn until `dispatch_once` initializes `PFPosterPathURLResourceValues` and repair succeeds. |
| `repaired == YES` | `100000` µs (100 ms) | Low-overhead steady state detecting if `PosterBoard` dies (`kill(target, 0) != 0`) and respawns. |
| `!repaired && failures >= 50` | `500000` µs (500 ms) | Backoff after 50 consecutive repair failures (e.g., if `PosterFoundation` globals never initialize or contract mismatches). |

**How to poll `/private/var/mobile/.liter8-reboot-request` every ~2 seconds without altering PosterBoard cadence:**

1. **Clock choice (`clock_gettime(CLOCK_MONOTONIC, &ts)`):**
   - Verified in `iPhoneOS27.0.sdk/usr/include/_time.h:159-160,181,185` and `libSystem.tbd:1126`: `CLOCK_MONOTONIC` (`_CLOCK_MONOTONIC = 6`), `CLOCK_UPTIME_RAW` (`_CLOCK_UPTIME_RAW = 8`), `clock_gettime()`, and `clock_gettime_nsec_np()` are all available since iOS 10.0 / macOS 10.12 (well below `-miphoneos-version-min=15.0` in `device/photoforce/build.sh:21`).
   - Verified in `iPhoneOS27.0.sdk/usr/include/mach/mach_time.h:53-62`: `mach_continuous_time()` advances across device sleep (like `CLOCK_MONOTONIC`), whereas `mach_absolute_time()` / `CLOCK_UPTIME_RAW` pause during sleep; however, `mach_continuous_time()` returns raw Mach ticks requiring `mach_timebase_info` scaling.
   - **Recommended:** `clock_gettime(CLOCK_MONOTONIC, &ts)` (computing `uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec`). It is standard POSIX, requires no `mach_timebase_info` arithmetic, never jumps backwards on NTP/wall-clock changes (unlike `CLOCK_REALTIME` or `time(NULL)`), works identically on macOS host tests without Darwin-only `_np` extensions, and advances across sleep so waking from lock/sleep does not delay an overdue check. (If `clock_gettime` returns `!= 0` or `ts.tv_sec < 0`, treat as non-fatal / skip or fall back safely rather than reading uninitialized `ts`.)

2. **Non-intrusive loop integration:**
   - Maintain `uint64_t last_reboot_poll_ns = 0;` and `bool have_reboot_poll = false;` (or pass `&reboot_state` struct into a pure-C tick helper).
   - On each `for (;;)` iteration, **after** the PosterBoard check/repair block and **before** `usleep(...)` (`device/photoforce/pfwatch.m:114-115`), run:
     ```c
     if (!have_reboot_poll || now_ns - last_reboot_poll_ns >= kRebootPollIntervalNs) {
         pfwatch_reboot_check_and_run(&reboot_state);
         // Refresh timestamp after acting so a slow failed child cannot trigger twice back-to-back.
         last_reboot_poll_ns = monotonic_now_ns();
         have_reboot_poll = true;
     }
     ```
   - Keeping `usleep(repaired ? 100000 : (failures < 50 ? 10000 : 500000));` untouched guarantees:
     - **Zero delay to PosterBoard repair:** When no request file exists (normal steady state), the reboot check runs once every `2.00s` (at 10 ms cadence -> `[2.00s, 2.01s]`; at 100 ms cadence -> `[2.00s, 2.10s]`; at 500 ms backoff -> `[2.00s, 2.50s]`) and performs a single fast `open(..., O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)` returning `ENOENT`.
     - **Early-boot vs delayed-first-poll note:** Checking immediately on iteration 0 (`!have_reboot_poll`) vs waiting 2 s after `pfwatch` start: waiting 2 s (`last_reboot_poll_ns = now_ns` initialized before `for (;;)`) gives PosterBoard time to launch and start repairing if needed, though once `unlink` precedes execution, even an immediate check cannot loop. Either way, `unlink` before execution is the real loop guard.

### 1.3 Logging Helper (`watch_log`, `kWatchLog`) & Root-in-`/var/mobile` Safety

Current logging in `device/photoforce/pfwatch.m`:
- `kWatchLog = "/private/var/mobile/pfwatch.log"` (`pfwatch.m:28`), chosen because `/var/mobile` already exists at early boot (`launchd` opens `StandardOutPath`/`StandardErrorPath` there before `~/Library/SpringBoard` exists on freshly restored devices, `pfwatch.m:23-27`).
- `ensure_repaired` (`pfwatch.m:60-78`) opens `kWatchLog` with `open(kWatchLog, O_WRONLY | O_CREAT | O_APPEND, 0644)`, saves `STDOUT_FILENO`/`STDERR_FILENO` via `dup()`, redirects stdout/stderr to `output`, calls `pfruntimeprobe_entry(3, argv)`, `fflush(NULL)`, and restores `saved_stdout`/`saved_stderr`.
- `watch_log(pid_t target, int result)` (`pfwatch.m:82-87`) opens `kWatchLog` with `fopen(kWatchLog, "a")` and prints `"[pfwatch] target %d ensure exit %d\n"`.
- `main()` (`pfwatch.m:93-97`) also uses `fopen(kWatchLog, "a")` to log `"[pfwatch] pid %d started\n"`.

**Critical security issue — writing to `/private/var/mobile/pfwatch.log` as `root`:**
1. **`pfwatch` runs as `root` (uid 0)** because `JBBOOT_JOB` in `device/add_jbboot.py:48-62` omits `UserName` (same pattern documented in `device/patch_launchd_cache.py:65-66`).
2. **`/private/var/mobile` is owned by `mobile` (uid 501):** Any unsandboxed `mobile` process (or any process with write access to `/private/var/mobile`) can `unlink` `/private/var/mobile/pfwatch.log` (even if root-owned `0644`, because directory write permission governs `unlink` when the directory lacks sticky bit) and replace it with a **symlink** or **FIFO** or **hardlink** pointing to a sensitive root-owned file (e.g., `/private/var/root/.liter8/l8reboot.sha256` or `/var/jb/etc/lhook.deny`).
3. Both `fopen(kWatchLog, "a")` (`pfwatch.m:83,93`) and `open(kWatchLog, O_WRONLY | O_CREAT | O_APPEND, 0644)` (`pfwatch.m:60`) **follow symlinks** and lack `O_NONBLOCK`/`O_NOFOLLOW`/`O_CLOEXEC`/`fstat` checks!

**Safe logging pattern for all `pfwatch` log writes (startup, `watch_log`, `ensure_repaired`, and reboot-watch events):**
- Replace direct `fopen(kWatchLog, "a")` and raw `open(kWatchLog, ...)` with one shared helper (e.g., `pfwatch_open_safe_log_fd()`):
  ```c
  int fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
  if (fd >= 0) {
      struct stat st;
      if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
          st.st_uid != expected_root_uid || st.st_nlink != 1) {
          close(fd);
          fd = -1;
      }
  }
  ```
- Why each check matters:
  - `O_NOFOLLOW`: refuses a symlink at the final component (`ELOOP`).
  - `O_NONBLOCK`: prevents blocking indefinitely if an unprivileged user planted a FIFO at `pfwatch.log`.
  - `O_CLOEXEC`: prevents leaking the log fd across `fork()`/`posix_spawn()`.
  - `fstat` (`S_ISREG`, `st_uid == expected_root_uid`, `st_nlink == 1`): rejects device nodes, FIFOs, hardlinks on `/private/var`, or pre-created files owned by `mobile` (`uid 501`) — note that `S_ISREG` + `st_uid` prevents `mobile` from pre-creating `pfwatch.log` or tricking `pfwatch` into appending to a hardlinked root file (`st_nlink > 1`).
  - Note on `O_NONBLOCK` after `open`: for regular files (`S_ISREG`), `O_NONBLOCK` has no adverse effect on `write`/`dprintf`/`fdopen`, or can be cleared with `fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)` if needed.
- **No log spam:** Missing `.liter8-reboot-request` (`ENOENT`) must produce **zero log lines**. Persistent invalid request files (wrong owner/mode/symlink) should log **at most once per error state** until cleared/changed, so `pfwatch.log` cannot grow unboundedly across days of uptime.

### 1.4 Single-Instance Lock (`kWatchLock`) & `com.jbboot` Launchd Supervision

- **Single-instance lock (`pfwatch.m:29,90-91`):**
  ```c
  int lock = open(kWatchLock, O_WRONLY | O_CREAT, 0644);
  if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB) != 0) return 0;
  ```
  - `kWatchLock` is `/private/var/tmp/liter8-pfwatch.lock` (`pfwatch.m:29`).
  - **Missing flags in existing code:** `open` lacks `O_NOFOLLOW` and `O_CLOEXEC`. Because `/private/var/tmp` is world-writable (`1777`, `pfwatch.m:25`), `O_NOFOLLOW` prevents following a symlink planted there; `O_CLOEXEC` prevents any child (`l8reboot`) spawned by `pfwatch` from inheriting the `flock` file descriptor!
  - **Clean exit contract (`return 0`):** Exiting `0` on `flock` contention aligns with `device/add_jbboot.py:54-56`:
    ```python
    "KeepAlive": {"SuccessfulExit": False},
    ```
    If a second `pfwatch` starts and sees the lock held, `return 0` tells `launchd` not to respawn it (`SuccessfulExit: False`), whereas an abnormal crash (`!= 0` or signal) causes `launchd` to restart `com.jbboot`.
- **Launch chain (`device/add_jbboot.py:43-62`, `device/boot/jbboot.sh:33-112`):**
  1. `launchd` reads `/System/Library/xpc/launchd.plist` (requiring `launchd_unsecure_cache=1`, `device/add_jbboot.py:6-8`) and starts `com.jbboot` at boot (`RunAtLoad: True`, `POSIXSpawnType: "Interactive"`, `EnablePressuredExit: False`, `EnableTransactions: False`, `StandardOutPath` & `StandardErrorPath` = `"/var/mobile/jbboot.log"`, `KeepAlive: {"SuccessfulExit": False}`).
  2. `launchd` spawns `/bin/sh /usr/local/bin/jbboot.sh` (`add_jbboot.py:51`; System `/bin/sh` is required because `launchd` rejects `/var/jb/*` binaries with `EPERM`, `jbboot.sh:20-25`, `add_jbboot.py:16-23`).
  3. `jbboot.sh` logs `"=== jbboot start ==="` (`:43`), runs `/usr/local/bin/sbextissue` (`:50-58`), `/usr/local/bin/personaalloc` (`:71-85`), and `/usr/local/bin/l8boot` (`:94-98`, which creates `/tmp/bin` & `/tmp/usr/bin` links and `fork()`s a detached child that waits 20 s for SpringBoard before writing `/var/jb/.lhook_enabled`).
  4. `jbboot.sh:103-105` executes `exec "$PFWATCH"` (`/usr/local/bin/pfwatch`), replacing `/bin/sh` in-place under `launchd`'s `com.jbboot` PID while keeping `stdout`/`stderr` on `/var/mobile/jbboot.log`.

---

## 2. Safest Way to Verify and Execute `/usr/local/bin/l8reboot` Under `launchd` Supervision

### 2.1 Request File Validation (`/private/var/mobile/.liter8-reboot-request`)

1. **TOCTOU-safe open + `fstat`:**
   - Open directly with `open(req_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)` (never `lstat` followed by `open`, and never `O_RDONLY` without `O_NONBLOCK`, which would hang `pfwatch` if an attacker placed a FIFO at `req_path`).
   - Note: use `O_NOFOLLOW` rather than `O_NOFOLLOW_ANY` (`sys/fcntl.h:159`), because on iOS `/var` is a symlink to `private/var` and on macOS host tests `TMPDIR` (`/var/folders/...`) also traverses `/var -> private/var`.
   - Call `fstat(req_fd, &st)` on that open fd and require:
     - `S_ISREG(st.st_mode)` — rejects directories, FIFOs, sockets, character/block devices.
     - `(st.st_mode & (S_IWGRP | S_IWOTH)) == 0` (i.e., `(st.st_mode & 0022) == 0`) — rejects group-writable and world-writable files. (Optionally reject `S_ISUID | S_ISGID` as well, or check `(st.st_mode & 07022) == 0`.)
     - `st.st_nlink == 1` — rejects hardlinked files on the `/private/var` Data volume.
     - `st.st_uid == 0 || st.st_uid == allowed_uid` — accepts only `root` (`0`) or `mobile` (`501`).

2. **`getpwnam("mobile")` vs hardcoded `501`:**
   - **Repo precedent:** Every existing privilege/ownership check across `device/` hardcodes `501` for `mobile` (`device/localauthfix/l8_passcode_store.c:94`, `device/localauthfix/l8_acm.m:77`, `device/localauthfix/l8localauth.m:2715`, `device/install_bootstrap.sh:311,376-379`, `device/fetch_payloads.sh:219`).
   - **SDK/runtime facts:** `getpwnam` and `getpwnam_r` are declared in `iPhoneOS27.0.sdk/usr/include/pwd.h:101,103`. However:
     - On iOS, `getpwnam("mobile")` relies on `opendirectoryd` (and/or `/etc/passwd`) during early `com.jbboot` startup, adding unnecessary Mach IPC latency/failure surface to `pfwatch`'s main loop; `getpwnam()` (non-`_r`) also uses static global storage.
     - On macOS hosts during unprivileged unit tests (`Tests/pfwatch-reboot-watch-tests.py`), user `"mobile"` does **not** exist in OpenDirectory, so `getpwnam("mobile")` returns `NULL`!
     - Never allow `getpwnam` failure to fail-open.
   - **Recommended:** Default `PFWATCH_ALLOWED_UID` to `(uid_t)501` (matching `l8_passcode_store.c:94` and `l8_acm.m:77`) and allow compile-time override `-DPFWATCH_ALLOWED_UID=...` for host tests. If `getpwnam_r("mobile", ...)` is ever queried on device, treat it only as a sanity cross-check against `501` (never accepting an unverified fallback if `getpwnam_r` unexpectedly returns a different non-zero UID, and never failing open).

3. **Unlink BEFORE acting (and fail closed if `unlink` fails):**
   - Because `/private/var/mobile` lives on the persistent Data volume (`/dev/disk1s2`), it **survives userspace reboots** (`device/reboot/l8reboot.c:6-10`; `UNTETHERED_USERSPACE_REBOOT.md` §3.2).
   - Call `unlink(req_path)` **immediately after `fstat` validates the request and BEFORE opening/hashing/executing `l8reboot`**, then `close(req_fd)`.
   - **Critical fail-closed rule:** If `unlink(req_path) != 0` (even if `errno == ENOENT`, meaning another actor removed it in the race window, or `EPERM`/`EROFS`/`UF_IMMUTABLE`), **`pfwatch` MUST log the failure and REFUSE to execute `l8reboot`**! If `unlink` failed due to an immutable flag or permission error and `pfwatch` proceeded anyway, `reboot3(RB2_USERREBOOT)` would succeed, PID 1 would restart `pfwatch`, and `pfwatch` would see the unremoved file again — creating an **infinite userspace-reboot loop**.
   - Unlinking before pin/binary verification also ensures that if `l8reboot` or `l8reboot.sha256` is broken or `reboot3` returns an error, the request is **one-shot consumed** and `pfwatch` does not retry `l8reboot` every 2 seconds.

### 2.2 Pin File & Binary Verification (`/private/var/root/.liter8/l8reboot.sha256` and `/usr/local/bin/l8reboot`)

1. **Exact format of `/private/var/root/.liter8/l8reboot.sha256`:**
   - Verified in `device/sshrd_provision.sh:1844-1846,1878-1904` and `verify` at `device/sshrd_provision.sh:2610-2642`:
     - Parent directory `/mnt2/root/.liter8` (`/private/var/root/.liter8`): real directory (not symlink), `chown 0:0`, `chmod 0700` (`drwx------`).
     - File `/mnt2/root/.liter8/l8reboot.sha256` (`/private/var/root/.liter8/l8reboot.sha256`): real regular file (not symlink), `chown 0:0`, `chmod 0600` (`-rw-------`).
     - Exact contents: `printf '%s\n' "$l8reboot_sha"` where `l8reboot_sha` is 64 lowercase hex characters (`[0-9a-f]{64}`) followed by a single `\n` — **65 bytes total** (also asserted in `Tests/provision-guards-tests.py:826-828,1460-1464` and parsed via `SHA256_RE = re.compile(r"^[0-9a-f]{64}$")` in `scripts/device_userspace_reboot.py:24,252-261`).
   - **Validation steps in `pfwatch`:**
     - Open `pin_path` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
     - `fstat(pin_fd, &pin_st)`: require `S_ISREG(pin_st.st_mode)`, `pin_st.st_uid == expected_root_uid` (0 on device), `(pin_st.st_mode & 07777) == 0600` (or at minimum `(pin_st.st_mode & 0077) == 0` when `PFWATCH_REQUIRE_ROOT_BIN` is set; note `sshrd_provision.sh:2623` strictly requires `-rw-------` = `0600`), `pin_st.st_nlink == 1`, and `pin_st.st_size == 65` (or `64`–`65`, rejecting trailing bytes).
     - Read into a 66-byte buffer (handling `EINTR`) to confirm EOF at byte 65 (or 64); verify every one of the 64 hex bytes is `'0'..'9'` or `'a'..'f'` (strictly lowercase `[0-9a-f]`, matching `sshrd_provision.sh:1845` and `device_userspace_reboot.py:24`), plus optional single trailing `'\n'` at index 64; decode to `uint8_t expected_digest[CC_SHA256_DIGEST_LENGTH]`.

2. **TOCTOU-safe binary validation of `/usr/local/bin/l8reboot`:**
   - Verified in `device/sshrd_provision.sh:1865-1868,2583-2608`: `/usr/local/bin/l8reboot` is installed as a regular file, `chown 0:0`, `chmod 0755` (`-rwxr-xr-x`).
   - **Validation steps in `pfwatch`:**
     - Open `bin_path` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
     - `fstat(bin_fd, &bin_st)`:
       - `S_ISREG(bin_st.st_mode)`
       - `bin_st.st_uid == expected_root_uid` (`0` on device when `PFWATCH_REQUIRE_ROOT_BIN == 1`)
       - `(bin_st.st_mode & 07777) == 0755` (strictly matches `sshrd_provision.sh:2589`; equivalently `(bin_st.st_mode & (S_IWGRP | S_IWOTH | S_ISUID | S_ISGID)) == 0 && (bin_st.st_mode & S_IXUSR) != 0` if tests use `0700`/`0755`, though enforcing `0755` or `!(mode & (0022 | S_ISUID | S_ISGID)) && (mode & S_IXUSR)` works cleanly)
       - `bin_st.st_nlink == 1`
       - `bin_st.st_size > 0 && bin_st.st_size <= kMaxRebootBinSize` (e.g. 16 MiB cap prevents DoS if corrupted)
     - Stream exact bytes from **that same open `bin_fd`** using CommonCrypto (`#include <CommonCrypto/CommonDigest.h>`):
       - Verified in `iPhoneOS27.0.sdk/usr/include/CommonCrypto/CommonDigest.h:172-205` and `iPhoneOS27.0.sdk/usr/lib/libSystem.tbd:126`: `_CC_SHA256_Init`, `_CC_SHA256_Update`, `_CC_SHA256_Final`, and `_CC_SHA256` are exported directly by `libSystem` — **no extra `-l` or `-framework` link flag is needed** in `device/photoforce/build.sh` or host clang builds (matching `device/localauthfix/l8_passcode_store.c:4` + `device/localauthfix/build.sh:36-38,63-70`).
       - Loop `read(bin_fd, buf, sizeof(buf))` (e.g., 16 KiB buffer, retrying on `EINTR`), feeding `(CC_LONG)n` to `CC_SHA256_Update`, tracking `total_read`, failing closed on read error or `total_read != (uint64_t)bin_st.st_size`.
     - Finalize with `CC_SHA256_Final(actual_digest, &ctx)` and compare with `timingsafe_bcmp(actual_digest, expected_digest, CC_SHA256_DIGEST_LENGTH) == 0` (verified in `iPhoneOS27.0.sdk/usr/include/_string.h:212` and `libSystem.tbd:1264`).
     - Close `bin_fd` before executing.

3. **`fexecve` availability & residual TOCTOU window:**
   - **Verified in `iPhoneOS27.0.sdk` and `MacOSX27.0.sdk`:** Neither `<unistd.h>` nor `libSystem.tbd` provides `fexecve(2)` on iOS or macOS (searching `usr/include` and `libSystem.tbd` returns zero matches).
   - Therefore, executing `/usr/local/bin/l8reboot` by path after closing `bin_fd` is the only OS-supported path. On a normally booted Liter8 device, `/usr/local/bin/l8reboot` resides on the **read-only System volume** (`/dev/disk1s1`, `scripts/device_userspace_reboot.py:34`) and ad-hoc execution requires trustcache registration (`StaticTrustCache` / `AMFIIsCDHashInTrustCache`), so an unprivileged process cannot swap `/usr/local/bin/l8reboot` between `close(bin_fd)` and `exec`. (Host tests on writable temp dirs verify the open-fd SHA-256 check prior to execution.)

### 2.3 Executing `/usr/local/bin/l8reboot`: Direct `execl` vs `fork()`+`execl()`/`execve()`+`waitpid` vs `posix_spawn()`+`waitpid`

| Dimension | Direct `execl` in `pfwatch` | `fork()` + `execve`/`execl` + `waitpid` | `posix_spawn` + `waitpid` (cf. `device/ddiwatch/ddiwatch.c:35-69`) |
| --- | --- | --- | --- |
| **Preserves `pfwatch` on `l8reboot` failure (`exit 1`)** | **NO.** Replaces `pfwatch` in PID; `KeepAlive: {"SuccessfulExit": False}` (`add_jbboot.py:56`) restarts all of `jbboot.sh`, re-running `sbextissue`, `personaalloc`, `l8boot`, and adding a false `=== jbboot start ===` entry to `/var/mobile/jbboot.log` (breaking `device_userspace_reboot.py:483` start-count verification). | **YES.** Parent stays alive, reaps child (`waitpid`), logs failure to `pfwatch.log`, and resumes PosterBoard loop seamlessly. | **YES.** Same parent resilience and synchronous reaping (`ddiwatch.c:63-69`). |
| **Preserves `pfwatch` if `l8reboot` exits `0` without tearing down `pfwatch`** | **NO.** `KeepAlive: {"SuccessfulExit": False}` treats exit `0` as clean completion and **does NOT restart `com.jbboot`**, permanently dropping PosterBoard repair. | **YES.** Parent reaps child, keeps `kWatchLock`, and stays alive until `launchd` kills all jobs during `reboot3` teardown. | **YES.** Same. |
| **Behavior when `reboot3(RB2_USERREBOOT)` succeeds** | Replaces `pfwatch`; `launchd` tears down userspace and re-execs PID 1. | `launchd` tears down all userspace processes (including `pfwatch` and child if still running) and re-execs PID 1 (`/sbin/launchd`), which reloads `launchd.plist` and runs `com.jbboot` -> `jbboot.sh` -> `exec pfwatch`. | Same (`launchd` tears down all processes and restarts `com.jbboot` -> `jbboot.sh` -> `exec pfwatch`). |
| **Zombies / orphans** | None, because `pfwatch` ceases to exist. | **None** if parent calls `waitpid(child, &status, 0)` retrying `EINTR`, with `SIGCHLD` left at `SIG_DFL` (never `SIG_IGN`/`SA_NOCLDWAIT`, which makes `waitpid` fail `ECHILD`). | **None** with `waitpid(child, &status, 0)` (`EINTR` retry, `SIGCHLD` = `SIG_DFL`). |
| **Darwin Foundation / Objective-C / `libdispatch` multithreading safety** | N/A (replaces process). | **Requires strict care:** `pfwatch` links `Foundation` (`build.sh:22`) and `pfruntimeprobe_entry` calls `dlopen(PosterFoundation)` + `dispatch_once` (`pfruntimeprobe.m:234,246`), which initializes `libobjc` / `CoreFoundation` / `libdispatch`. Child between `fork()` and `exec` **must** call only async-signal-safe functions (`dup2`, `close`, `execve`/`execv`, `_exit(127)`) — **never** `exit()`, `fprintf`, `malloc`, `watch_log`, or Objective-C! Prefer `execve(bin_path, argv, clean_envp)` (or `execv`) over variadic `execl`. | **Safest:** Single `__posix_spawn` kernel syscall (`libSystem.tbd:1889,2199`); never forks a multithreaded Foundation/`libdispatch` address space. |
| **FD inheritance (`kWatchLock`, log/open fds)** | Leaks any non-`O_CLOEXEC` fds (including `kWatchLock` at `pfwatch.m:90`) into `l8reboot`. | Safe if `kWatchLock` and all log/validation fds use `O_CLOEXEC` (plus child explicitly `dup2`s `/dev/null` -> `STDIN_FILENO` and `safe_log_fd` -> `STDOUT_FILENO`/`STDERR_FILENO` before `exec`). | Safe + atomic: `POSIX_SPAWN_CLOEXEC_DEFAULT` (`sys/spawn.h:62`) closes all fds except those explicitly wired via `posix_spawn_file_actions_addopen`/`adddup2`, alongside `O_CLOEXEC`. |
| **`lhook` `posix_spawn` interposition edge case** | Not affected unless `pfwatch` exited and restarted after `.lhook_enabled`. | **`execve`/`execv`/`execl` are NOT interposed by `lhook`** (`lhook.c:439-440` only interposes `posix_spawn` and `posix_spawnp`), and `execve` lets parent supply clean `envp` (`PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin`). | Normally safe because `com.jbboot` spawns `pfwatch` at early boot before `l8boot` writes `/var/jb/.lhook_enabled`; **however**, if `pfwatch` were ever restarted after `.lhook_enabled` is set, `lhook` inside `pfwatch` would interpose `posix_spawn` and inject `TweakLoader.dylib` into `l8reboot` unless `l8reboot` is added to `device/launchdhook/lhook.deny` (`l8reboot` is currently absent from `kHardDeny`, `kDefaultDeny`, and `lhook.deny`). |

**Key SDK / runtime verifications:**
- `fork()` and `execl()`/`execv()`/`execve()` in `iPhoneOS27.0.sdk/usr/include/unistd.h:453-459` are tagged `__WATCHOS_PROHIBITED __TVOS_PROHIBITED` (permitted on iOS; `device/boothelper/l8boot.c:329` already uses `fork()`).
- `POSIX_SPAWN_CLOEXEC_DEFAULT` (`0x4000`) is available in `iPhoneOS27.0.sdk/usr/include/sys/spawn.h:62`.
- **Recommendation:** Either:
  - **`fork()` + `execve()` + `waitpid()`** with `fflush(NULL)` before `fork()`, `O_CLOEXEC` on `kWatchLock` and all non-stdio fds, child redirecting stdin (`O_RDONLY` `/dev/null`) and stdout/stderr (`safe_log_fd` opened before `fork` or via `open` with `O_NOFOLLOW`) then calling `execve(bin_path, argv, clean_env)` and `_exit(127)` on error, OR
  - **`posix_spawn()` + `POSIX_SPAWN_CLOEXEC_DEFAULT` + `waitpid()`** (matching `device/ddiwatch/ddiwatch.c:35-69`) paired with adding `l8reboot` to `device/launchdhook/lhook.deny` (so even a late-restarted `pfwatch` never injects ElleKit into `l8reboot`, avoiding `CODESIGNING / Invalid page` if any tweak calls `MSHookFunction` on `22H390`).
  - Between the two, **`posix_spawn` + `POSIX_SPAWN_CLOEXEC_DEFAULT` + `lhook.deny` entry** completely avoids Darwin Foundation/ObjC post-`fork` constraints, while **`fork()` + `execve()`** avoids any dependency on `lhook.deny` if strictly restricted to async-signal-safe calls in the child. In both cases, **do NOT use direct `execl` in `pfwatch`**, and **do NOT set `SIGCHLD` to `SIG_IGN`**.

---

## 3. Host-Testability Design (Unprivileged macOS, No iOS SDK Required)

### 3.1 Why `pfwatch.m` Should Delegate to a Pure-C Header/Module

`device/photoforce/pfwatch.m` cannot be compiled as-is for unprivileged macOS host unit tests without guarding or splitting because:
1. `pfwatch.m:4-5` directly `#include`s `"pfruntimeprobe.m"`, which imports `<Foundation/Foundation.h>`, `<ptrauth.h>` (`pfruntimeprobe.m:13,65`), `mach_vm_read_overwrite`, `mach_vm_write`, and hardcoded iOS `PosterFoundation` framework paths (`pfruntimeprobe.m:24-25`).
2. `pfwatch.m:89-117` runs an unconditional `for (;;)` loop in `main()`.

Following the proven repo pattern in `device/launchdhook/lhook_session.h`, `device/boothelper/l8boot.c` + `Tests/l8boot-tests.py`, and `device/reboot/l8reboot.c` + `Tests/l8reboot-tests.py`:

- Extract the reboot-request watch, safe log opener, SHA-256 verification, and child execution into a **pure-C header** (e.g., `device/photoforce/pfwatch_reboot.h`, or a `.c` + `.h` pair with `device/photoforce/build.sh` updated to compile both `pfwatch.m pfwatch_reboot.c`).
  - Making it pure C (`<CommonCrypto/CommonDigest.h>`, `<errno.h>`, `<fcntl.h>`, `<signal.h>`, `<stdbool.h>`, `<stdint.h>`, `<stdio.h>`, `<stdlib.h>`, `<string.h>`, `<sys/stat.h>`, `<sys/wait.h>`, `<time.h>`, `<unistd.h>`, and `<spawn.h>` if `posix_spawn` is used) removes all `Foundation` / `Objective-C` / `ptrauth` / iOS-SDK dependencies from the unit-tested module.
  - Keeping a standalone header-only module (`static` functions, like `lhook_session.h`) or compiling `pfwatch_reboot.c` with `-DPFWATCH_REBOOT_TEST_MAIN` allows `Tests/pfwatch-reboot-watch-tests.py` to compile directly with `xcrun clang -Wall -Wextra -Werror -O2` on macOS (CLT-only, no Xcode or iOS SDK needed).
  - Update `device/photoforce/build.sh:18,21` to include `-Wextra -Werror` (matching `device/reboot/build.sh:18` and `device/boothelper/build.sh:16`) and ensure `device/photoforce/build.sh` still signs `pfruntimeprobe` and `pfwatch` identically.

### 3.2 Recommended Compile-Time Macro Surface

| Macro | Default (Device Production) | Host-Test Override (`Tests/pfwatch-reboot-watch-tests.py`) |
| --- | --- | --- |
| `PFWATCH_REQUEST_PATH` | `"/private/var/mobile/.liter8-reboot-request"` | Temp-dir path in `tempfile.TemporaryDirectory()` |
| `PFWATCH_PIN_PATH` | `"/private/var/root/.liter8/l8reboot.sha256"` | Temp-dir pin file path |
| `PFWATCH_REBOOT_BIN` | `"/usr/local/bin/l8reboot"` | Temp-dir mock executable (compiled C mock or `#!/bin/sh` script) |
| `PFWATCH_LOG_PATH` | `"/private/var/mobile/pfwatch.log"` | Temp-dir log path |
| `PFWATCH_ALLOWED_UID` | `501` (`mobile`) | `os.getuid()` for positive tests; `0` or `99999` in a second compiled binary to test non-matching request UID without root |
| `PFWATCH_REQUIRE_ROOT_BIN` | `1` | `0` for positive tests (or keep `1` paired with `PFWATCH_ROOT_UID`), `1` with `PFWATCH_ROOT_UID=0` in a negative binary to test non-root `l8reboot` / `l8reboot.sha256` rejection without root |
| `PFWATCH_ROOT_UID` | `0` | `os.getuid()` for positive tests (validates `pin`, `bin`, and `log` ownership against test uid); `0` in negative test binary |
| `PFWATCH_REBOOT_POLL_NS` | `2000000000ULL` (2 seconds) | Small value or overridden via deterministic `pfwatch_reboot_tick(&state, synthetic_now_ns)` entry point |

**Note on testing UID enforcement without root:** Because an unprivileged macOS test process (`os.getuid() != 0`) cannot `chown` files to `0` or `501`, compiling **two** small test binaries inside `Tests/pfwatch-reboot-watch-tests.py` (exact pattern used in `Tests/l8reboot-tests.py:101,188`):
1. **Main host binary** (`PFWATCH_ALLOWED_UID={os.getuid()}`, `PFWATCH_ROOT_UID={os.getuid()}`, `PFWATCH_REQUIRE_ROOT_BIN=0` or matching `PFWATCH_ROOT_UID={os.getuid()}`): tests all request modes (`0600`, `0644`, `0620`, `0666`), symlinks, FIFOs, directories, hardlinks (`st_nlink > 1`), unlink-before-exec, pin format (`64`-hex+`\n`, `64`-hex no newline, uppercase, wrong length, bad char, `0644` mode rejection), binary SHA-256 match/mismatch, `0755` vs `0777`/`0644`/`4755`, child exit `0` / `1` / signal reaping, FD `O_CLOEXEC` leak check, monotonic 2 s gating, and `pfwatch.log` symlink/FIFO rejection.
2. **Strict root-UID binary** (`PFWATCH_ALLOWED_UID=99999`, `PFWATCH_ROOT_UID=0`, `PFWATCH_REQUIRE_ROOT_BIN=1`): proves that files owned by `os.getuid()` (`!= 0` and `!= 99999`) are rejected for request file, pin file, and binary!
3. **Optional iPhoneOS SDK cross-compile test** (patterned on `L8RebootIOSSDKBuildTests` in `Tests/l8reboot-tests.py:308-399`, skipping cleanly if `LITER8_IOS_SDK`/Xcode SDK is absent): stages `device/photoforce/` + `tools/ldid_macosx_arm64` in a temp dir, runs `build.sh`, and verifies `arm64` + `arm64e`, `flags=0x2(adhoc)`, `codesign -v`, and preserved `pfruntimeprobe.ent` entitlements on both `pfwatch` and `pfruntimeprobe`.

---

## 4. Regression Checklist for Existing PosterBoard Repair & Device Paths

Every change to `device/photoforce/` must be checked against these concrete regression risks:

1. **PosterBoard Watch Cadence & Responsiveness (`device/photoforce/pfwatch.m:115`)**
   - [ ] `usleep(repaired ? 100000 : (failures < 50 ? 10000 : 500000))` remains unchanged; `pfwatch` does not sleep `2s` per iteration.
   - [ ] `open(request_path, ...)` includes `O_NONBLOCK` so a planted FIFO never hangs the PosterBoard loop.
   - [ ] Reboot-request check is gated by monotonic elapsed time (`clock_gettime(CLOCK_MONOTONIC, &ts)`), never `CLOCK_REALTIME`, so wall-clock/NTP adjustments neither freeze nor busy-poll the check.
   - [ ] Binary read size is capped (`S_ISREG` + max size) so hashing cannot stall the loop indefinitely.

2. **`pfruntimeprobe_entry` & `pfruntimeprobe` Integrity (`pfwatch.m:4-6,55-80`, `pfruntimeprobe.m`)**
   - [ ] New headers/helpers appear after `#undef main` (`pfwatch.m:6`) with zero symbol/macro collisions; `pfruntimeprobe` binary remains free of reboot-watch code.
   - [ ] `device/photoforce/pfruntimeprobe.ent` is **not** modified to add `com.apple.private.xpc.launchd.userspace-reboot` (`pfruntimeprobe` keeps exact minimal entitlements; `22H390` `KernelPPLRestrictedEntitlementsResolver` behavior stays identical).
   - [ ] If `fork()` is used, `fflush(NULL)` precedes `fork()` and the child uses only async-signal-safe calls + `_exit(127)` (never `exit()`, stdio, malloc, or Foundation/ObjC after `pfruntimeprobe_entry` initialized `PosterFoundation` / `dispatch_once`), or `posix_spawn()` is used to avoid fork-after-Foundation entirely.
   - [ ] `ensure_repaired()` (`pfwatch.m:60-78`) still restores `STDOUT_FILENO`/`STDERR_FILENO` cleanly and does not leak `saved_stdout`/`saved_stderr`.

3. **Single-Instance `flock` (`kWatchLock`, `pfwatch.m:29,90-91`)**
   - [ ] `kWatchLock` (`/private/var/tmp/liter8-pfwatch.lock`) is opened with `O_NOFOLLOW | O_CLOEXEC` (or `fcntl(..., F_SETFD, FD_CLOEXEC)`), preventing child `l8reboot` from inheriting the exclusive lock fd and preventing `/private/var/tmp` symlink redirection.
   - [ ] Parent `pfwatch` holds `lock` open across failed/succeeded child `l8reboot` invocations and still exits `0` when another instance holds the lock.

4. **`pfwatch.log` Safety & Stability (`kWatchLog`, `pfwatch.m:28,60-87,93-97`)**
   - [ ] Startup log (`:93`), `watch_log` (`:83`), `ensure_repaired` (`:60`), and reboot-watch logs all open `kWatchLog` with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat` (`S_ISREG`, `st_uid == expected_root_uid`, `st_nlink == 1`), closing the existing root-in-`/var/mobile` symlink/FIFO/hardlink attack surface.
   - [ ] Absent `.liter8-reboot-request` (`ENOENT`) logs nothing; invalid persistent request files are rate-limited/logged once per state change so `/private/var/mobile/pfwatch.log` never fills storage.
   - [ ] Child `l8reboot` stdout/stderr redirection uses safe log fd (or `/dev/null` on failure) and parent logs its exit summary only after `waitpid` returns (no interleaved writes).

5. **`com.jbboot` Supervision & Provisioning (`jbboot.sh`, `add_jbboot.py`, `sshrd_provision.sh`)**
   - [ ] `pfwatch` never calls direct `execl`; parent stays in `com.jbboot`'s PID (`exec "$PFWATCH"` at `jbboot.sh:105`), avoiding spurious `KeepAlive: {"SuccessfulExit": False}` restarts of `jbboot.sh` and false `=== jbboot start ===` lines in `/var/mobile/jbboot.log` (`scripts/device_userspace_reboot.py:483`).
   - [ ] `SIGCHLD` remains `SIG_DFL` (never `SIG_IGN`) so `waitpid` always reaps children and inspects status.
   - [ ] If `posix_spawn` is used, `l8reboot` is added to `device/launchdhook/lhook.deny` (or `fork()`+`execve()` with clean `envp` is used) so a restarted `pfwatch` with `.lhook_enabled` active cannot inject `lhook`/`TweakLoader.dylib` into `l8reboot` (avoiding `CODESIGNING / Invalid page` on `22H390`).
   - [ ] `device/sshrd_provision.sh:1801-1804` still installs the rebuilt `pfwatch` to both `/mnt1/usr/local/bin/pfwatch` and `/mnt2/jb/usr/bin/pfwatch` (and consider upgrading `pfwatch` provisioning/verify to atomic `.usbl8r-new` + SHA-256/`codesign -v` readback matching `l8reboot` at `:1854-1876`).
   - [ ] `device/finalize.sh:842` and `scripts/device_userspace_reboot.py:502-505` detect `pfwatch` in `/bin/ps aux`.

6. **Post-Userspace-Reboot PosterBoard Repair & Loop Safety (UNVERIFIED on `d331pap` hardware)**
   - [ ] `.liter8-reboot-request` is unlinked **before** `l8reboot` verification/execution, and failure to `unlink` aborts the reboot — preventing an infinite userspace-reboot loop across `/private/var` persistence that would block `PosterBoard` and `SpringBoard` indefinitely.
   - [ ] `l8reboot` still unlinks `/var/jb/.lhook_enabled` before `reboot3(RB2_USERREBOOT)` (`device/reboot/l8reboot.c:82-86`) so PID 1 re-exec and `com.jbboot -> jbboot.sh -> pfwatch` start cleanly before `l8boot` re-enables injection after SpringBoard settles.
   - [ ] Pre-reboot `pfwatch` termination by `launchd` releases the kernel `flock` on `/private/var/tmp/liter8-pfwatch.lock`, allowing the post-reboot `pfwatch` instance (with fresh `highest_seen = 0` in `posterboard_pid()`) to acquire `flock` and repair the new `PosterBoard` PID even though XNU `usrctl_full()` does not wipe `/private/var/tmp`.
   - [ ] **Smallest discriminating device test (operator-only on `iPhone11,6` / `d331pap` / `22H390`, UNVERIFIED):** After `fw provision`, `fw finalize`, and confirming `l8reboot status` -> `JAILBROKEN` (see `docs/runs/UNTETHERED_RUNBOOK.md`), verify `/var/mobile/pfwatch.log` shows initial `PosterBoard` `ensure exit 0`; create a `0644` file owned by `mobile` (501) at `/private/var/mobile/.liter8-reboot-request` (testing negative `0666`/symlink rejection first, then valid file); confirm within ~2 s that `.liter8-reboot-request` disappears, userspace reboots, `jbboot.log` increments `=== jbboot start ===`, `/bin/ps aux` shows a new `pfwatch` PID, and `/var/mobile/pfwatch.log` records `[pfwatch] pid <new> started` plus `[pfwatch] target <posterboard_pid> ensure exit 0`.
