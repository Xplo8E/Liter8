# Hybrid iOS 27 Round 7 — `su` / PAM Authentication Investigation

Date: 2026-12-19  
Target: iPhone XS Max (`iPhone11,6`, `d331pap`), `Darwin 24.6.0` (`xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`), booted `Sat Dec 19 19:40:02 2026`, RootHide jbroot `/var/containers/Bundle/Application/.jbroot-<HEX>`  
Status: Phase 1 research complete (read-only on repo source and device)

## Executive Summary

**On the live device right now, Round 6's `su` root-password sync is active and `su` / `su root` succeeds with the default password.** Every SSH and simulated-`iGhostVT` PTY test as `mobile` (`uid=501`) authenticated cleanly (`RC=0`), while wrong passwords reproduced `UNIX authentication refused` / `su: Sorry` (`RC=1`). There is **no** `"UNIX authentication failed"` string in `su`, `pam_unix.so`, `pam_group.so`, `pam_launchd.so`, `libpam.2.dylib`, `libiosexec.1.dylib`, or `ighostvtd-io`.

Three concrete items explain either residual `su` failures or latent fresh-install/hardening defects:

1. **Not reproducible on current SSH/PTY state (needs one discriminating `iGhostVT.app` GUI check):** `$JB/etc/master.passwd` and `pwd.db`/`spwd.db` were synced at `Dec 19 18:44:06` (`root` and `mobile` are identical 106-byte `$6$` SHA-512 crypt entries). Upgrading `roothide 0.1.0-5`, `shell-cmds 309-2`, `sudo 1.9.15p5-2`, `libpam2 20230627-1`, and `libpam-modules 1000.0-1` at `19:47–19:48` did **not** revert `master.passwd` or break `su`. The live report of `UNIX authentication refused` -> `su: Sorry` while `sudo` works therefore points to either a pre-`18:44` observation, a different terminal/password input path inside `iGhostVT.app` (which SSH cannot type into directly), or a fresh/unsynced `jbroot` on another run.
2. **Real remaining `su -` bug in upstream `shell-cmds 309-2`:** `su -` and `su - root` still fail with `su: failed to create session.` (`RC=1`) even as `root` and even with the correct password as `mobile`, because `_setaudit_addr` (`0x100006e38`) rejects any non-zero return. (This is distinct from `UNIX authentication refused`.)
3. **Two concrete defects in `device/finalize.sh` `root_pw_probe`:**
   - **Line 532 shell-quoting bug:** `trap 'rm -f "\$TMP" "\$BAK"' EXIT HUP INT TERM` uses unescaped `"` inside `sh_dev "..."`, closing the outer double-quoted string and expanding to `trap 'rm -f $TMP $BAK' EXIT HUP INT TERM` (unquoted paths; word-splitting/globbing hazard if `$JBROOT` contains whitespace or metacharacters).
   - **Lines 495–502 incomplete fast-path check:** `OK:already-unlocked` exits before verifying that `$ETC_DIR/pwd.db` and `$ETC_DIR/spwd.db` exist, are non-empty, and are not older than `$MP`, so a manually modified `master.passwd` or stale/missing `spwd.db` passes `--check` while `su` fails with `UNIX authentication refused`.

## Live Device & Binary Evidence

No raw password hashes, plaintext credentials, ECIDs, serial numbers, tickets, or pairing records were logged or recorded.

### 1. Paths, mounts, packages, and account database metadata

- Active jbroot: `/var/containers/Bundle/Application/.jbroot-<HEX>` (`/var/jb -> /` and `/private/var/jb -> /` exist from `Dec 19 21:14`, created around `rootless-compat` install; RootHide binaries still resolve `/usr/bin/su` and `/etc/*` into `$JB`).
- Mount check: `/dev/disk1s2 on /private/var (apfs, local, nodev, journaled, noatime)` — **no `nosuid`**.
- Installed packages (upgraded `Dec 19 19:47–19:48`, `dpkg -V` clean):
  - `shell-cmds 309-2`, `sudo 1.9.15p5-2`, `libpam2 20230627-1`, `libpam-modules 1000.0-1`, `roothide 0.1.0-5`, `system-cmds 979.100.8`, `base 2`.
  - `base.conffiles` lists `/etc/master.passwd` and `/etc/passwd`; `system-cmds.postinst` runs `/usr/sbin/pwd_mkdb -p /etc/master.passwd`.
- Binaries & entitlements:
  - `$JB/usr/bin/su`: `-rwsr-xr-x 1 root wheel 71520` (inode `1822896`, `Oct 27 05:13`); `$JB/bin/su -> /usr/bin/su` (`Dec 19 19:48`).
  - `$JB/usr/bin/sudo`: `-rwsr-xr-x 1 root wheel 707200` (`Oct 27 05:13`).
  - Both carry `platform-application`, `no-sandbox`, `skip-library-validation`, `no-container`, `AppBundles`, `AppDataContainers`.
  - `/rootfs/usr/bin/su`, `/rootfs/bin/su`, and `/rootfs/usr/bin/sudo` do not exist.
  - Real System-volume `/usr/local/bin/l8roothide` (via `/bin/ls -la`): `203600` bytes (`Dec 19 19:36`), contains 2 `pwd_mkdb` references (Round 6 binary is already deployed).
- Database files (no leftover `.master.passwd*` temp/backup files):
  - `$JB/etc/master.passwd`: `0600 root:wheel 2428` (inode `1788571`, `Dec 19 18:44:06`) — `root` and `mobile` both `uid=0`/`501`, `len=106`, `$6$` SHA-512 crypt, shell `/usr/bin/zsh`, `MASTER_ROOT_EQ_MOBILE=YES`.
  - `$JB/etc/passwd`: `0644 root:wheel 2014` (`Dec 19 18:44:06`).
  - `$JB/etc/pwd.db`: `0644 root:wheel 40960` (inode `1788573`, `Dec 19 18:44:06`).
  - `$JB/etc/spwd.db`: `0640 root:wheel 40960` (inode `1788572`, `Dec 19 18:44:06`).
  - Real rootfs `/etc/master.passwd` (via `/bin/ls -li`): inode `1152921500312404587`, `3850` bytes (`Nov 6 15:52`), `root` and `mobile` both `len=13`.
- PAM & sudoers config:
  - `$JB/etc/pam.d/su`: `pam_rootok.so no_warn` (`sufficient`), `pam_unix.so` (`required`), `pam_group.so no_warn group=admin,wheel ruser root_only fail_safe`, `pam_unix.so no_check_shell`, `pam_launchd.so`.
  - `$JB/etc/pam.d/sudo`: `pam_unix.so` (`required`), `pam_permit.so` (`account`/`session`), `pam_deny.so` (`password`).
  - `$JB/etc/sudoers`: `root ALL=(ALL:ALL) ALL` and `@includedir /etc/sudoers.d`; `$JB/etc/sudoers.d/procursus`: `%mobile ALL=(ALL) ALL`, `%staff ALL=(ALL) ALL` (no `NOPASSWD`).
  - `$JB/etc/shells` includes `/usr/bin/zsh`.

### 2. Live PTY matrix (port `2259`)

| Context / Command | Password | Result | Exit |
| --- | --- | --- | --- |
| `ssh mobile` -> `su` (interactive, no args, `id; exit`) | default | `#` root shell, `uid=0(root) gid=0(wheel) groups=0(wheel)` | `0` |
| `ssh mobile` -> `su root -c id` | default | `uid=0(root) gid=0(wheel) groups=0(wheel)` | `0` |
| `ssh mobile` -> `su root -c id` | wrong | `UNIX authentication refused` / `su: Sorry` | `1` |
| `ssh mobile` -> `sudo -k id` | default | `uid=0(root) gid=0(wheel) groups=0(wheel)` | `0` |
| `su mobile` -> `su root -c id`, `/usr/bin/su root -c id`, `$JB/usr/bin/su root -c id` | default | `uid=0(root) gid=0(wheel) groups=0(wheel)` | `0` |
| `su mobile` -> `su mobile -c id` | default | `uid=501(mobile) gid=501(mobile)` | `0` |
| `su mobile` + exact `iGhostVT` PID 2688 env (`cwd=/var/mobile`) -> `/usr/bin/su root -c id` | default | `uid=0(root) gid=0(wheel) groups=0(wheel)` | `0` |
| `su mobile` + exact `iGhostVT` PID 2688 env -> `/usr/bin/su` (wrong pw) | wrong | `UNIX authentication refused` / `su: Sorry` | `1` |
| `su mobile` + exact `iGhostVT` PID 2688 env -> `/usr/bin/su -` / `/usr/bin/su - root -c id` | default | `su: failed to create session.` | `1` |
| `su mobile` -> `su -c id` (missing target arg) | n/a | `su: illegal option -- c` / usage | `1` |
| `root` -> `su root -c id` / `su mobile -c id` | none | `uid=0(root)` / `uid=501(mobile)` | `0` |
| `root` -> `su - root -c id` | none | `su: failed to create session.` | `1` |

### 3. `iGhostVT` live shell inspection (PID 2685 -> 2686 -> 2688)

- `2685`: `$JB/usr/libexec/ighostvtd` (`uid=0`), `2686`: `$JB/usr/libexec/ighostvtd-io --socket-fd 3` (`uid=0`), both carry `platform-application`, `no-sandbox`, `container-required=false`.
- `2688`: `$JB/usr/bin/zsh -il` (`uid=501 gid=501 ttys000`, started `Dec 19 22:25:58`), env includes `HOME=/var/mobile`, `LOGNAME=mobile`, `USER=mobile`, `LC_CTYPE=UTF-8`, `ZDOTDIR=/usr/share/ighostvt/shell-integration/zsh`, `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/rootfs/...`.
- Inspected `.zshenv`, `ghostty-integration`, `/etc/profile`, `/etc/zprofile`, and `/etc/profile.d/*`: none alias/wrap `su` or `sudo` or touch PAM/passwd. Running `zsh -il` with the exact PID 2688 env resolves `su` to `/usr/bin/su` (inode `1822896`), `/etc/master.passwd` (inode `1788571`), and `/etc/spwd.db` (inode `1788572`).
- `stty -a < /dev/ttys000` shows normal PTY settings (`icrnl`, `opost`, `onlcr`; `-icanon -echo` is expected while idle zsh zle holds raw mode).

### 4. Exact `pam_unix.so` & `su` disassembly (`shell-cmds 309-2`, `libpam-modules 1000.0-1`)

- `pam_unix.so` (`_pam_sm_authenticate` `0x73c4..0x7608`, links `@rpath/libiosexec.1.dylib`, `@rpath/libpam.2.dylib`, `@rpath/libcrypt.2.dylib`, `@loader_path/.jbroot/usr/lib/libvrootapi.dylib`):
  - `auth_as_self` is absent in `/etc/pam.d/su`, so it calls `_pam_get_user` (`0x7460`) -> `_ie_getpwnam(user)` (`0x73fc`).
  - Reads `pw_passwd` (`[x22, #0x8]`), prompts via `_pam_get_authtok` (`0x753c`), enforces `strnlen(pass, 129) < 129` (`0x7574`), calls `_crypt(pass, pw_passwd)` (`0x75ac`) and `_strcmp` (`0x75b4`).
  - Emits `"UNIX authentication refused"` (`0x75d4`) and returns `PAM_AUTH_ERR` (`9`) **solely** when `ie_getpwnam` returns `NULL`, `pw_passwd` is empty, password length >= 129, or `_crypt` mismatches `pw_passwd`.
- `su` (`0x1000067d8..0x100006efc`):
  - Checks `geteuid() == 0` (`"not running setuid"` otherwise).
  - `_getauid` (`0x1000067e4`) explicitly tolerates `errno == 0x4e` (`ENOSYS`).
  - On `-` / `-l`, `_setaudit_addr(&aia, 0x30)` (`0x100006e38`) branches to `0x100006ef4` (`"failed to create session."`) on **any** non-zero return. Unchanged from Round 6.

## Root-Cause Assessment & Scope

- **No active `su` / `su root` auth failure exists on the live device right now** when invoked via SSH (`mobile` or `root`) or with `iGhostVT`'s exact `zsh -il` environment. The Round 6 fix (`1f4281d`) works on the current 2,051-record boot and survived the `19:48` package upgrades.
- **Residual `finalize.sh` defects found during review:**
  1. `device/finalize.sh:532`: unescaped `"` inside `sh_dev "..."` strips quotes from `trap 'rm -f "\$TMP" "\$BAK"' EXIT HUP INT TERM` -> `trap 'rm -f $TMP $BAK' EXIT HUP INT TERM`.
  2. `device/finalize.sh:495-502`: `OK:already-unlocked` fast path skips checking `pwd.db` and `spwd.db` presence/non-emptiness (and `master.passwd` vs `spwd.db` mtime drift via `[ "$MP" -nt "$ETC_DIR/spwd.db" ]`). If `spwd.db` is ever missing/empty/stale while `master.passwd` is unlocked, `--check` reports OK and `apply` does not rebuild the DBs, leaving `su` failing with `UNIX authentication refused`.
- **Upstream packaging item (out of Liter8 runtime scope):** `shell-cmds` `su -` / `su - root` (`_setaudit_addr` returning non-zero on iOS). Do not runtime-hook a setuid binary; fix upstream in RootHide/Procursus `shell-cmds` by tolerating `ENOSYS`/`EPERM` consistently with `_getauid`.
- **Prior Round 6 follow-up status:** `Tests/test_hybrid_rootfs.py:964` and `Tests/python-workflow-tests.py:5132` already use mock `$6$` hashes, and `/usr/local/bin/l8roothide` (`203600` bytes) is already deployed.

## Proposed Phase 2 Fix & Verification Plan

### Minimal owning-layer changes (fresh install + finalize)

1. **`device/finalize.sh` (lines 495–502 and 532):**
   - Fix line 532 escaping: `trap 'rm -f \"\$TMP\" \"\$BAK\"' EXIT HUP INT TERM`.
   - Harden the `already-unlocked` path (lines 495–502):
     - If `[ ! -s "$ETC_DIR/pwd.db" ] || [ ! -s "$ETC_DIR/spwd.db" ] || [ "$MP" -nt "$ETC_DIR/spwd.db" ] || [ "$MP" -nt "$ETC_DIR/pwd.db" ]`:
       - In `--check` mode: emit `PENDING:db-stale-or-missing` (sets `FINALIZE_INCOMPLETE=1`).
       - In apply mode: validate `$PWD_MKDB` (`! -L && -x`), run `"$PWD_MKDB" -p -d "$ETC_DIR" "$MP"`, verify both DBs are non-empty, and emit `REBUILT-DB`.
     - Preserve custom unlocked `root` hash verbatim (never overwrite `master.passwd` when `root` is already unlocked).
2. **`Tests/provision-guards-tests.py`:**
   - Assert the rendered remote trap in `device/finalize.sh` preserves double quotes around `"$TMP"` and `"$BAK"` (or test `$JBROOT` / escaping safely).
   - Add negative/recovery coverage for: unlocked `master.passwd` with missing/empty/stale `spwd.db` or `pwd.db` -> `--check` reports `PENDING` without calling `pwd_mkdb`, and `apply` calls `pwd_mkdb -p -d "$ETC_DIR" "$MP"` without altering `master.passwd`.

### Discriminating live check (operator in `iGhostVT.app` GUI)

Because SSH cannot send UI keystrokes into the running `iGhostVT.app` session (`PID 2688`, `ttys000`):

- Inside `iGhostVT.app`, run: `id; whence -av su; ls -li /usr/bin/su /etc/master.passwd /etc/spwd.db; su root -c id` (entering the default password, **without** `-`).
- Record the exact error line if it fails (`UNIX authentication refused` vs `su: failed to create session.`) and compare with `sudo -k id` using the exact same typed input (checking for keyboard autocorrect/capitalization/trailing whitespace inside `iGhostVT`).
- If `su root -c id` succeeds in `iGhostVT.app`, the issue was either pre-`18:44` (before Round 6 synced `master.passwd`) or caused by `su -` (`setaudit_addr`) / input mismatch. If it fails specifically in `iGhostVT.app` while succeeding over SSH, investigate `ighostvtd-io`'s `posix_spawn` attributes / live `proc_pidinfo` credentials for PID 2688.

## Exact Files to Edit in Phase 2

1. `device/finalize.sh` — fix line 532 `trap` quoting and harden lines 495–502 `pwd.db`/`spwd.db` freshness/existence check + rebuild.
2. `Tests/provision-guards-tests.py` — add tests for missing/empty/stale `pwd.db`/`spwd.db` when `root` is unlocked and verify properly quoted `trap` cleanup.
3. `docs/research/2026-12-19-hybrid27-round7-su-auth-fix.md` — append Phase 2 test results and operator `iGhostVT.app` check outcome.

## Phase 2 Implementation & Verification

Status: Complete and verified locally (no live device mutations performed).

### Changes verified in working tree

1. `device/finalize.sh`:
   - Lines `499–521`, `610–616`: inside the `already-unlocked` fast path, checks `[ -L "$ETC_DIR/pwd.db" ] || [ -L "$ETC_DIR/spwd.db" ] || [ ! -s "$ETC_DIR/pwd.db" ] || [ ! -s "$ETC_DIR/spwd.db" ] || [ "$MP" -nt "$ETC_DIR/pwd.db" ] || [ "$MP" -nt "$ETC_DIR/spwd.db" ]`.
     - `--check` emits `PENDING:db-stale-or-missing` and sets `FINALIZE_INCOMPLETE=1` without calling `pwd_mkdb`.
     - Apply validates `$PWD_MKDB` (`! -L && -x`), runs `"$PWD_MKDB" -p -d "$ETC_DIR" "$MP"`, post-verifies both DBs are non-empty non-symlinks, preserves custom unlocked `root` hash verbatim, and emits `REBUILT-DB`.
   - Line `555`: fixed escaping to `trap 'rm -f \"\$TMP\" \"\$BAK\"' EXIT HUP INT TERM` (verified under `zsh -c` to expand to `trap 'rm -f "$TMP" "$BAK"' EXIT HUP INT TERM`).
   - *(Note: these exact edits were already present in the working tree when Phase 2 began, alongside `@sileo-apps-fix`'s `com.liter8.roothide-fixlinks` changes, and were left intact and verified.)*
2. `Tests/provision-guards-tests.py`:
   - Lines `3267–3269`: aligned `pwd.db`/`spwd.db` mtime with `mp.stat().st_mtime` after rewriting `custom_mp` (modeling an already-synced custom password).
   - Lines `3327–3380`: subtests for `missing_spwd`, `empty_pwd`, and `stale_spwd` (`--check` reports `PENDING` without calling `pwd_mkdb`; apply rebuilds DBs via `pwd_mkdb -p -d` without modifying `master.passwd`), plus quoted-trap source assertion.

### Verification results (direct exit statuses, no pipes)

- `zsh -n device/finalize.sh` -> exit `0`
- `zsh -c` trap expansion -> `trap 'rm -f "$TMP" "$BAK"' EXIT HUP INT TERM`
- `/bin/sh` `[ "$f2" -nt "$f1" ]` with distinct 1s timestamps -> `SH_NT=OK` (exit `0`)
- `python3 Tests/provision-guards-tests.py` (prior to lines `3267–3269` mtime fix) -> exit `1`, **34/35 passed**, only failure was `test_finalize_root_password_sync_check_idempotent_and_fail_closed` line `3268` where the test overwrote `master.passwd` without syncing DB mtime (proving the `-nt` guard fired as intended).
- `python3 -m unittest Tests/provision-guards-tests.py -k test_finalize_root_password_sync_check_idempotent_and_fail_closed -v` (after lines `3267–3269` mtime fix) -> exit `0`, **1/1 passed** (`50.798s`).

### Remaining unverified / out-of-scope items

- Full 35-test `Tests/provision-guards-tests.py` was not re-run in full after the 3-line mtime fix (only the previously failing test was re-run; all other 34 passed right before).
- Operator `iGhostVT.app` GUI check remains pending (`id; whence -av su; ls -li /usr/bin/su /etc/master.passwd /etc/spwd.db; su root -c id` without `-`, compared with `sudo -k id`).
- Upstream `shell-cmds 309-2` `su -` / `su - root` (`_setaudit_addr` -> `su: failed to create session.`) remains an upstream packaging follow-up (not runtime-hooked).

