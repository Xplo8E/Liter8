# Hybrid iOS 27 Round 6 — `su` / PAM Authentication Root-Cause Report

Date: 2026-12-19  
Target: iPhone XS Max (`iPhone11,6`, `d331pap`), iOS 27 `24B156` userland on iOS 18 `22H390` kernel/SEP, RootHide mode (`.jbroot-E8CAE29F5E2392B0`)  
Status: Phase 1 research complete (read-only on device; no source files modified)

## Executive Summary

**Primary root cause (`su` fails while `sudo` works):** In the Procursus jailbreak root (`$JB/etc/master.passwd`, compiled into `$JB/etc/spwd.db`), **`root`'s password field is literally `!` (1-byte locked marker)** while `mobile`'s password field is a valid 106-character `$6$` (SHA-512 crypt) hash. `sudo` authenticates the calling user (`mobile`), whereas `su` / `su root` authenticates the target user (`root`) via `pam_unix.so`, where `_crypt(input, "!")` can never equal `"!"`. On the live device, `su` prints `UNIX authentication refused` followed by `su: Sorry` (not `"UNIX authentication failed"`, which does not exist in `su`, `libpam.2.dylib`, or any `pam_*.so`).

SSH login as `root` still works because `/usr/local/bin/dropbear` is a non-RootHide System binary that authenticates against the **real** read-only rootfs `/etc/master.passwd`, where Apple's stock `root` and `mobile` entries both carry a 13-character DES crypt hash (prefix `/smx`).

The upstream Procursus bootstrap (`device/bootstrap_1900.tar.zst`) ships `root:!:0:0::...` and only ever runs `pw usermod 501 -h 0` (UID 501, `mobile`) inside `prep_bootstrap.sh`, even interactively. `device/finalize.sh` runs `NO_PASSWORD_PROMPT=1 "$JBROOT/bin/sh" "$JBROOT/prep_bootstrap.sh"` and never unlocks or synchronizes `root` in `$JB/etc/master.passwd` + `pwd.db`/`spwd.db`.

## Live Device & Binary Evidence

No raw password hashes, credentials, ECIDs, UDIDs, serial numbers, tickets, or pairing records were logged or recorded.

### 1. Binaries, permissions, mounts, and packages

- Active jbroot: `/var/containers/Bundle/Application/.jbroot-E8CAE29F5E2392B0`
- `/private/var` is mounted **without `nosuid`**: `/dev/disk1s2 on /private/var (apfs, local, nodev, journaled, noatime)`
- Installed packages: `libpam2 20230627`, `libpam-modules 1000.0`, `shell-cmds 309`, `sudo 1.9.15p5`, `system-cmds 979.100.8`, `base 2`, `roothide 0.1.0`
- Setuid binaries (real path verified via `/bin/ls -ln`):
  - `$JB/usr/bin/su`: `-rwsr-xr-x 1 0 0 78992` (Mach-O arm64)
  - `$JB/usr/bin/sudo`: `-rwsr-xr-x 1 0 0 678864` (Mach-O arm64)
  - `$JB/usr/bin/passwd`, `$JB/usr/bin/chpass`, `$JB/usr/bin/login`: all `-rwsr-xr-x 1 0 0`
- `$JB/bin/su -> .jbroot/usr/bin/su` resolves properly (`$JB/bin/.jbroot -> ../.jbroot`, `$JB/.jbroot -> .`); executing `"$JB/bin/su" root -c id` as `root` returns `uid=0(root) gid=0(wheel) groups=0(wheel)` (`RC=0`). `dpkg -V` lists `/bin/su -> /usr/bin/su` as missing only because RootHide rewrites absolute symlinks to `.jbroot/...`.
- `su`, `sudo`, `libpam.2.dylib`, and all `pam_*.so` link against `@rpath/libiosexec.1.dylib`, `@rpath/libpam.2.dylib`, and `@loader_path/.jbroot/usr/lib/libvrootapi.dylib` (`pam_unix.so` also links `@rpath/libcrypt.2.dylib`). RootHide path redirection works normally: `stat` reports identical device:inode for `/etc/pam.d/su`, `/etc/master.passwd`, `/etc/spwd.db`, `/usr/bin/su`, and `/usr/lib/pam/pam_unix.so` vs their `$JB/...` paths.
- System `/usr/libexec/opendirectoryd` is absent, and none of `su`, `sudo`, `libpam.2.dylib`, or `pam_unix.so` import OpenDirectory symbols. Authentication is strictly local (`_ie_getpwnam` + `_crypt` against `$JB/etc/spwd.db`).
- `$JB/etc/shells` includes `/usr/bin/zsh`; both `root` and `mobile` in `$JB/etc/master.passwd` have `pw_change=0`, `pw_expire=0`, and shell `/usr/bin/zsh`.

### 2. PAM configs and `$JB/etc/sudoers.d`

`$JB/etc/pam.d/su`:
```text
# su: auth account session
auth       sufficient     pam_rootok.so no_warn
auth       required       pam_unix.so
account    required       pam_group.so no_warn group=admin,wheel ruser root_only fail_safe
account    required       pam_unix.so no_check_shell
password   required       pam_unix.so
session    required       pam_launchd.so
```

`$JB/etc/pam.d/sudo`:
```text
# sudo: auth account password session
auth       required       pam_unix.so
account    required       pam_permit.so
password   required       pam_deny.so
session    required       pam_permit.so
```

`$JB/etc/sudoers.d/procursus`:
```text
%mobile ALL=(ALL) ALL
%staff ALL=(ALL) ALL
```

`$JB/etc/group` (relevant entries):
```text
wheel:*:0:root
staff:*:20:root
admin:*:80:root
mobile:*:501:mobile
```

`$JB/usr/lib/pam/` contains `pam_deny.so`, `pam_group.so`, `pam_launchd.so`, `pam_nologin.so`, `pam_permit.so`, `pam_rootok.so`, `pam_sacl.so`, `pam_self.so`, `pam_unix.so`, and `pam_uwtmp.so` (no OpenDirectory PAM module).

### 3. Live account database comparison (metadata only)

| Store | `root` hash state | `mobile` hash state | Notes |
| --- | --- | --- | --- |
| `$JB/etc/master.passwd` (`0600 0:0`, Dec 18 03:04) | **locked: literal `!` (len 1)** | set: `$6$V...` (len 106, SHA-512 crypt) | Compiled into `$JB/etc/pwd.db` (`0644 0:0`) and `$JB/etc/spwd.db` (`0640 0:0`, Dec 18 03:04) |
| Real rootfs `/etc/master.passwd` (via `/bin/cat`, Nov 6 15:52) | set: `/smx...` (len 13, DES crypt) | set: `/smx...` (len 13, DES crypt) | `root == mobile`; read by non-RootHide `/usr/local/bin/dropbear` |
| `device/bootstrap_1900.tar.zst` (`./var/jb/etc/master.passwd`) | **locked: literal `!` (len 1)** | set: `$6$...` (len 106, SHA-512 crypt) | Same upstream Procursus layout (`nobody` is `*`) |

All other accounts in `$JB/etc/master.passwd` (`nobody`, `daemon`, `_ftp`, ..., `_apt`) are `*`. Note: `bootstrap_roothide_1900.tar.zst` was not present locally on the host to inspect directly, so RootHide evidence is taken directly from the live `.jbroot-E8CAE29F5E2392B0` database.

### 4. Reproducer matrix (live PTY tests via `ssh -tt`)

| Command | Result | Mechanism |
| --- | --- | --- |
| `mobile` -> `su root -c id` | `UNIX authentication refused` / `su: Sorry` | `pam_rootok.so` fails (UID 501); `pam_unix.so` checks target `root` against `!` in `$JB/etc/spwd.db` -> `PAM_AUTH_ERR` (9) |
| `mobile` -> `su - root -c id` | `UNIX authentication refused` / `su: Sorry` | Same `pam_unix.so` failure at `auth` stage (before `setaudit_addr`) |
| `mobile` -> `su mobile -c id` | `uid=501(mobile) gid=501(mobile)` (`RC=0`) | `pam_unix.so` checks `mobile`'s `$6$` hash against default password -> matches; `account` + `session` (`pam_launchd.so`) succeed |
| `mobile` -> `sudo -k id` | `uid=0(root) gid=0(wheel) groups=0(wheel)` (`RC=0`) | `sudo` authorizes via `%mobile ALL=(ALL) ALL`, authenticates caller `mobile` against `$6$` hash |
| `root` -> `su root -c id` | `uid=0(root) gid=0(wheel) groups=0(wheel)` (`RC=0`) | `pam_rootok.so` (`sufficient`) short-circuits `pam_unix.so`; `account` + `session` (`pam_launchd.so`) succeed |
| `root` -> `su - root -c id` | `su: failed to create session.` (`RC=1`) | Secondary bug: `setaudit_addr` fails on iOS (see below) |
| `root` -> `su - mobile -c id` | `su: failed to create session.` (`RC=1`) | Same `setaudit_addr` failure |
| `root` SSH login via dropbear | succeeds | `/usr/local/bin/dropbear` reads real rootfs `/etc/master.passwd` (`len=13`) |

### 5. Why `prep_bootstrap.sh` and `device/finalize.sh` leave `root` locked

In `device/bootstrap_1900.tar.zst` (`prep_bootstrap.sh`):
```sh
/var/jb/usr/bin/chsh -s /var/jb/usr/bin/zsh mobile
/var/jb/usr/bin/chsh -s /var/jb/usr/bin/zsh root

if [ -z "$NO_PASSWORD_PROMPT" ]; then
    ...
    printf "%s\n" "$PASSWORD1" | /var/jb/usr/sbin/pw usermod 501 -h 0
fi

rm -f /var/jb/prep_bootstrap.sh
```
Even when `NO_PASSWORD_PROMPT` is unset, `prep_bootstrap.sh` only updates UID 501 (`mobile`) and leaves UID 0 (`root`) as `!`. In `device/finalize.sh`:
- Lines 443 and 463 invoke `NO_PASSWORD_PROMPT=1 "$JBROOT/bin/sh" "$JBROOT/prep_bootstrap.sh"` (explicitly asserted by `Tests/provision-guards-tests.py:2747`).
- `bootstrap_complete()` (lines 412–430) checks only `! -e prep_bootstrap.sh`, non-empty `pwd.db`/`spwd.db`, and `/usr/bin/zsh` shells for `root` and `mobile`.
- Line 2811 acknowledges the historical workaround: `verified setuid binaries and sudoers permissions (...; mobile elevates via sudo/sudo -s)`.
- `device/boot/jbboot.sh` does not touch PAM or `master.passwd`.

## Secondary Findings (Distinct from `UNIX authentication refused`)

1. **`su -` / `su -l` fails with `su: failed to create session.` (even as `root`):**
   - Disassembly of `$JB/usr/bin/su`:
     - At `0x10000412c..0x100004144`, `su` calls `_getauid` and tolerates `errno == 0x4e` (`ENOSYS` on Darwin).
     - On login (`-` / `-l`), at `0x100004744..0x100004774`, `su` calls `_setaudit_addr(&aia, 0x30)` with `ai_asid = -1`, `ai_termid.at_type = 4`; on any non-zero return it branches to `0x100004830` and exits with `"failed to create session."` before calling `pam_setcred`/`pam_open_session`.
   - Even after `root`'s password is unlocked, `su -` and `su - root` will fail until upstream `shell-cmds` (`su`) tolerates `ENOSYS`/`EPERM` from `setaudit_addr` consistently with `getauid`. (`su` and `su root` without `-` skip this call.)
   - This should be fixed in Procursus/RootHide `shell-cmds` packaging/source, **not** via runtime hooking of a setuid binary.

2. **Latent `pam_group.so` behavior in `$JB/etc/pam.d/su`:**
   - Disassembly of `$JB/usr/lib/pam/pam_group.so` (`_pam_sm_authenticate` at `0x40b4..0x4150` + `__cstring` at `0x42d5..0x42e6`) shows it calls `_openpam_get_option(pamh, "group")` and passes `"admin,wheel"` verbatim to `_ie_getgrnam` without splitting on `,`.
   - Because no group named `"admin,wheel"` exists in `$JB/etc/group`, it jumps to `0x4120`, sees `fail_safe` (present) and `deny` (absent), and returns `0` (`PAM_SUCCESS`).
   - Meanwhile, `mobile` is not in `wheel` (`wheel:*:0:root`) or `admin` (`admin:*:80:root`). If a future `libpam-modules` build splits comma-separated group names, `mobile -> su` would be rejected at the `account` stage. Do not blindly mutate `$JB/etc/group` (that changes group-based authorization broadly); record this as a future upgrade watch item.

3. **`device/roothide/l8roothide.c` `rerandomize` skips `pwd_mkdb`:**
   - Lines 725–740 rewrite `old_name` -> `new_name` in `etc/master.passwd` but never run `<new_primary>/usr/sbin/pwd_mkdb -p <new_primary>/etc/master.passwd`.
   - On the live device, `master.passwd` currently stores `/usr/bin/zsh` (not `.jbroot-.../usr/bin/zsh`), so it is not triggered here, but any rootless-style path containing `.jbroot-...` would leave `pwd.db`/`spwd.db` stale after `rerandomize`.

4. **Not yet live-tested (Phase 2 verification required):**
   - `pam_launchd.so` defaults to session type `"Background"` (`__cstring` at `0x43fc`). It succeeded for `root -> su root` and `mobile -> su mobile`, but the cross-UID `mobile (501) -> root (0)` `pam_open_session` path cannot execute on device until `root` is unlocked. Verify `mobile -> su root -c id` interactively after the Phase 2 fix.

## Proposed Architectural Fix

### Primary Fix (clean, idempotent, zero hardcoded passwords/hashes)

Add a dedicated, idempotent **root account password sync** step immediately after the `Procursus bootstrap` section in `device/finalize.sh` (supporting both `rootless` and `roothide` modes):

- **Do NOT add the check inside `bootstrap_complete()`**, because `prep_bootstrap.sh` deletes itself after first run; putting the check inside `bootstrap_complete()` would cause already-finalized devices to abort with `bootstrap is incomplete but prep_bootstrap.sh is absent`.
- Keep `NO_PASSWORD_PROMPT=1 ... prep_bootstrap.sh` intact (required for unattended finalize and asserted by `Tests/provision-guards-tests.py:2747`).
- Behavior:
  1. Read field 2 (crypt hash) of `^root:` and `^mobile:` from `$JBROOT/etc/master.passwd` on-device (never printing either hash value to stdout/stderr/logs).
  2. Classify `root` as **locked** if its field 2 is empty, `!`, `*`, or `*LOCKED*` (or missing? Missing `root:` entry must fail closed).
  3. In `--check` mode: if `root` is locked, report `PENDING: root password is locked in $JBROOT/etc/master.passwd (su root will fail)` and set `FINALIZE_INCOMPLETE=1`; if unlocked, report `ok`.
  4. In apply mode:
     - If `root` is **already unlocked** (e.g., user ran `passwd root`), leave `$JBROOT/etc/master.passwd` completely untouched (idempotent, preserves custom `root` password).
     - If `root` is **locked**, validate that `mobile`'s field 2 is a non-locked crypt hash (non-empty, not `!`, not `*`, not `*LOCKED*`, starts with `$` or length >= 13; otherwise fail closed without modifying `master.passwd`).
     - Atomically update only field 2 of the `^root:` line to match `mobile`'s hash via a `0600` temp file in `$JBROOT/etc/` (preserving all other fields and lines verbatim), `chown 0:0`, `chmod 0600`, `mv` into place, and run `"$JBROOT/usr/sbin/pwd_mkdb" -p "$JBROOT/etc/master.passwd"`.
     - Verify post-state: `^root:` is no longer locked and both `pwd.db` and `spwd.db` are non-empty.
- **Why copying `mobile`'s hash instead of hardcoding `alpine` or a hash:**
  - Zero plaintext credentials or static hashes committed or passed on argv/stdin.
  - Matches whatever terminal password `mobile` already has (default `alpine` right after `NO_PASSWORD_PROMPT=1`, or a user-chosen password if `prep_bootstrap.sh` / `passwd mobile` was run beforehand).
  - Does not weaken the security boundary: `$JB/etc/sudoers.d/procursus` already grants `%mobile ALL=(ALL) ALL`, and real rootfs `/etc/master.passwd` already ships identical `root` and `mobile` hashes.
  - Works identically in `rootless` and `roothide` modes without touching the read-only System volume.
  - Does not conflict with changing `mobile` or `root` independently via `passwd` later.
- Update `device/finalize.sh:2811` wording once `su` is verified (e.g., drop the implication that only `sudo`/`sudo -s` works).

### Optional Adjacent Fix (if approved by `@coordinator`)

- In `device/roothide/l8roothide.c:725-740`, track whether `etc/master.passwd` was modified during `rerandomize` and, if so, run `<new_primary>/usr/sbin/pwd_mkdb -p <new_primary>/etc/master.passwd` (when present and executable).

### Explicitly Out of Scope for This Change

- Do not touch `$JB/etc/pam.d/su` or `$JB/etc/group` (not the root cause; changing group membership broadens privileges unnecessarily).
- Do not hook `setuid` `su` at runtime for `setaudit_addr`; track `su -` separately in `shell-cmds` packaging.
- Do not modify the real read-only rootfs `/etc/master.passwd`.

## Exact Files to Touch in Phase 2

1. `device/finalize.sh` — add the idempotent `root` password unlock/sync step (and `--check` path) after `Procursus bootstrap` (~lines 476+); update line 2811 summary text.
2. `Tests/provision-guards-tests.py` — update/add unit tests for:
   - `--check` flagging locked `root` (`!`, `*`, empty) without mutating `master.passwd` or calling `pwd_mkdb`
   - apply syncing locked `root` from `mobile`'s crypt hash and invoking `pwd_mkdb -p`, preserving permissions (`0600`) and all other fields/lines
   - idempotency: already-unlocked custom `root` hash preserved untouched (no overwrite, no error)
   - fail-closed: locked/missing `mobile` hash refuses to modify `master.passwd`
   - both `rootless` and `roothide` modes
   - Note: fixture at `Tests/provision-guards-tests.py:2488-2495` currently writes `root:*:...` and `mobile:*:...` — must be updated or given a `pwd_mkdb` stub and valid mock hash.
3. `Tests/irisin-workflow-tests.py` — fixture at lines 1149–1153 currently writes `root:*:...` and `mobile:*:...` — update to valid non-locked mock hashes (or stub `pwd_mkdb`) so existing Irisin finalize tests continue to pass accurately.
4. *(Optional, only if approved)* `device/roothide/l8roothide.c` — run `pwd_mkdb -p` when `rerandomize` changes `etc/master.passwd`.
5. Live device verification after Phase 2: run `finalize.sh` (or `--check` then apply), then verify interactively via PTY:
   - `mobile -> su root -c id` returns `uid=0(root) gid=0(wheel)` (`RC=0`) (also proving `pam_launchd.so` cross-UID session switch)
   - `mobile -> su root -c id` with wrong password fails with `UNIX authentication refused` / `su: Sorry`
   - `mobile -> sudo -k id` still succeeds
   - `root -> su mobile -c id` still succeeds
   - Re-running `finalize.sh` is a no-op and does not alter a custom `root` password

## Phase 2 Implementation & Verification

Status: Implemented and live-verified on `iPhone11,6` (`.jbroot-E8CAE29F5E2392B0`).

### Critical `pwd_mkdb` finding during Phase 2

On RootHide, invoking `pwd_mkdb -p <file>` **without `-d <etc_dir>`** moves `<file>` to `/etc/master.passwd` (redirected into `$JB/etc/master.passwd`). Always pass **`-p -d "$ETC_DIR" "$MP"`** in both `device/finalize.sh` and `device/roothide/l8roothide.c`. (During Phase 2 probing, a temp-file invocation without `-d` overwrote `$JB/etc/master.passwd`; it was immediately restored byte-for-byte to 2,323 bytes from `device/bootstrap_1900.tar.zst` with `/var/jb/` -> `/` and rebuilt with `pwd_mkdb -p -d "$JB/etc" "$JB/etc/master.passwd"` before running the real sync verification.)

### Changes made

1. `device/finalize.sh` — added idempotent `root account password` step immediately after `Procursus bootstrap` (pure POSIX `sh`, zero `awk`/`sed` delimiter hazards, explicit `-d "$ETC_DIR"` to `pwd_mkdb`, atomic `0600` rewrite with backup/restore rollback on `pwd_mkdb` failure, fail-closed on locked/missing `mobile` hash, preserves custom unlocked `root` hashes, `--check` reports `PENDING` without mutating, never prints hash values). Updated line 2811 summary wording (`(${#suid_ok} ok)`).
2. `device/roothide/l8roothide.c` — added `rewrite_text_file_substr_ex(..., int *out_changed)` and invoked `<new_primary>/usr/sbin/pwd_mkdb -p -d <new_primary>/etc <new_primary>/etc/master.passwd` in `cmd_rerandomize` Step 5 when `etc/master.passwd` actually changed (trusted executable check via `irisin_file_present_and_trusted`). Rebuilt universal `device/roothide/l8roothide` via `device/roothide/build.sh` (`PASS: all l8roothide host self-tests passed`, `arm64 arm64e`, `203600` bytes).
3. `Tests/provision-guards-tests.py` — updated `_populate_roothide_finalize_env` with a mock `$6$` hash (including `/`) and a `pwd_mkdb` stub, and added `test_finalize_root_password_sync_check_idempotent_and_fail_closed` covering initial sync, `pwd_mkdb -p -d` args, `0600` mode, no hash leakage, custom `root` preservation/idempotency, `--check` on `!`/`*`/empty, `pwd_mkdb` failure rollback, and locked `mobile` fail-closed.
4. `Tests/irisin-workflow-tests.py` — updated lines 1149–1153 mock `master.passwd` to non-locked fake `$6$` hashes.

### Live device verification (exact `root_pw_probe` extracted via `zsh`)

- Pre-check: `PENDING:root-locked`
- Apply: `SYNCED` (`$JB/etc/master.passwd` `0600 0:0 2428` bytes, `passwd` `0644 0:0 2014`, `pwd.db` `0644 0:0 40960`, `spwd.db` `0640 0:0 40960`, `HASH_MATCH=YES len=106`, no leftover temp files)
- Post-check: `OK:already-unlocked`
- Re-apply (idempotency): `OK:already-unlocked`
- PTY `mobile -> su root -c id` (correct password): `uid=0(root) gid=0(wheel) groups=0(wheel)` (`SU_RC=0`) — also confirms cross-UID `pam_launchd.so` `Background` session succeeds
- PTY `mobile -> su root -c id` (wrong password): `UNIX authentication refused` / `su: Sorry` (`SU_RC=1`)
- PTY `mobile -> sudo -k id`: `uid=0(root) gid=0(wheel) groups=0(wheel)` (`SUDO_RC=0`)
- `root -> su mobile -c id`: `uid=501(mobile) gid=501(mobile)` (`RC=0`)

### Follow-ups outside owned files

- `Tests/test_hybrid_rootfs.py:963` (owned by `screen-recording-av`, confirmed in `#38`): mock `etc/master.passwd` has `mobile:*:` and needs a valid non-locked mock hash (or `pwd_mkdb` stub).
- `Tests/python-workflow-tests.py:5131`: mock `etc/master.passwd` also has `mobile:*:` (could not run locally under system `python3` due to missing `usb` module).
- `su -` / `su -l` (`setaudit_addr`) remains a separate `shell-cmds` packaging follow-up.
- Re-deploy rebuilt `device/roothide/l8roothide` (`/usr/local/bin/l8roothide`) on next System-volume provision pass.

