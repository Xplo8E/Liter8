# Round 10 — `su` refused + `/etc` password database recreation

Date: 2026-12-21 (device local time, +0700)
Device: live tethered iOS 27 userland on iOS 18 kernel (Darwin 24.6.0), RootHide mode
Access: `tools/sshdev` only, strictly read-only (no `passwd`, `chpass`, `pwd_mkdb`, `su`, `sudo`, no edits)
No password hashes, salts, `/etc/master.passwd` or `/etc/spwd.db` contents, credentials, ECIDs, serials, UDIDs, hostnames or jbroot IDs were printed, stored or copied into this repository.

## Status: ISSUES (writer identified and explained; `su` mechanism narrowed; two follow-ups)

## Executive summary

1. **What recreated `/etc/master.passwd`, `/etc/passwd`, `/etc/pwd.db`, `/etc/spwd.db`: the documented Liter8 `finalize` root-password sync in `device/finalize.sh` (lines ~500-650), not a daemon, cron job or periodic task.** It rewrote `root`'s password field to `mobile`'s hash and then ran `pwd_mkdb -p -d <etc> master.passwd`, which regenerates all four files. A leftover backup confirms it: `/private/var/tmp/liter8-r10-predeploy/master.passwd.213754.bak`, born `21:37:54`, mode `0600 root:wheel`, 2428 bytes (same size as the live `master.passwd`).
2. **Nothing on the device writes these files on a timer.** The files were recreated at `21:37:54` and again at `21:50:55` (new inodes), and a 12.5 minute inode watcher plus a later 13 minute watcher saw no further change.
3. **`su` refusal root cause is a password mismatch, not a group or PAM-config problem.** `root` and `mobile` now share one hash (`root_eq_mobile=1`), and that hash is the one `mobile` authenticates with (it is the same database `sudo` validates `mobile` against). The question "`su` refused while `sudo` works" therefore reduces to: what password is the caller typing, and is `su`'s target `root`.

## Evidence

### 1. The writer of the four files (live-read-only)

| Observation | Value |
| --- | --- |
| `master.passwd.213754.bak` birth | `2026-12-21 21:37:54` (+ name suffix `213754`) |
| Its mode / owner | `0600 root:wheel`, 2428 bytes, in `drwx------ root:wheel /private/var/tmp/liter8-r10-predeploy` |
| Directory mtime | `21:50` (the backup was removed then) |
| Backup vs live: `mobile` field | unchanged (`mobile_unchanged=1`) |
| Backup vs live: `root` field | changed (`root_changed=1`) |
| Backup vs live: entry count | `36` vs `36` (`line_counts bak=36 cur=36`) |
| Backup: `root_eq_mobile` / `salt_eq` | `0` / `1` (shared salt, different hash) |
| Live now: `root_eq_mobile` / `salt_eq` | `1` / `1` |
| Files under the jbroot (depth <= 3) newer than `21:30` | none |
| `/etc` entries newer than `21:30` | only the four files + the `/etc` directory |
| `/var/db/diagnostics` (unified log store) | absent -> no persistent unified log to query |
| `StartInterval` jobs on device | `com.apple.atrun` (30 s, idle), `us.diatr.shshd` (604800 s) |
| `/etc/periodic`, `/etc/crontab`, `/var/cron/tabs`, `/var/log/daily.log*` | absent |
| `dpkg` activity at those times | none (`status` mtime `21:15:42`; apt history ends `21:15:42`) |
| Files with birth time inside `21:37:45..21:38:05` (scanned `/private/var/tmp`, `/tmp`, `/etc`, `/var/log`, `/var/root`, `/var/mobile`, `/var/db`, depth 3) | exactly one: the `.bak` above |

Mechanism (static, from this repository):

- `device/finalize.sh:500-505` comment: Procursus ships `root` locked (`!`), `prep_bootstrap.sh` only sets `mobile`, so `su` / `su root` fails with `UNIX authentication refused` "even though `sudo` works for mobile". The code syncs `root`'s hash from `mobile` **only when `root` is still locked**.
- `device/finalize.sh:581-582` creates `$ETC_DIR/.master.passwd.liter8.$$` and `$ETC_DIR/.master.passwd.liter8-bak.$$`; `:610` runs `"$PWD_MKDB" -p -d "$ETC_DIR" "$MP"`.
- `device/finalize.sh:411-441` and `:527-543` treat `pwd.db`/`spwd.db` as needing a rebuild when missing, empty or older than `master.passwd`; `:639` warns `PENDING ... (su root will fail)`.

`pwd_mkdb` is the only program in this pipeline that recreates `passwd`, `pwd.db` and `spwd.db` alongside `master.passwd`, which matches all four files having new inodes within the same 19 ms window.

Two writes were observed, `21:37:54` and `21:50:55`, both while an operator session was active (`21:37` is 14 minutes after this boot at `21:23:47`; `21:50:55` is the write that made `root` equal `mobile`). Which exact command triggered each write is **not** recoverable now: the shell histories present on device (`/var/root/.zsh_history`, 5 lines) do not contain it, and the unified log store is absent.

### 2. Why `salt_eq=1` and `hash_eq=0`

- Both entries are 106-character `$6$` SHA-512 crypt (`hashlen=106`), same 16-character salt, different digest (`first_diff_pos=1`, `hash_diffs=84`).
- The current file is consistent, not truncated: both hashes are found 4 times inside `spwd.db` (and the shared salt 4 times), and `root`'s hash is absent from `pwd.db` (expected: `pwd.db` is the non-secret map). Entry count and sizes match the backup (`36` entries, 2428 bytes).
- So this is **not** a stale/template/partial overwrite. The plausible shape is two different passwords hashed with the same salt: a generated password set by a script or tool that reused one salt for both accounts, after which one account's password was changed (or the sync wrote a value derived from a stale source).

### 3. `sudo` works, `su` fails

- `sudo -k id` as `mobile` succeeded, so `pam_unix` validated `mobile` against the current database. `sudoers.d/procursus` is `%mobile ALL=(ALL) ALL` and `%staff ALL=(ALL) ALL`; `sudo`'s PAM stack is `auth pam_unix`, `account pam_permit`, `password pam_deny`, `session pam_permit`.
- `su`'s stack is `auth sufficient pam_rootok`, `auth required pam_unix`, `account required pam_group group=admin,wheel ruser root_only fail_safe`, `account required pam_unix no_check_shell`, `password pam_unix`, `session pam_launchd`.
- `UNIX authentication refused` is a `pam_unix` string (confirmed in `/usr/lib/pam/pam_unix.so`), so `su` fails at the `auth` stage before `pam_group` runs. `pam_group` is therefore not the cause, though `mobile` is also not a member of `admin`/`wheel` (`wheel:0:root`, `admin:80:root`, `mobile:501:mobile`; `mobile` only in `_analyticsusers`/`systemusers`).
- `su` authenticates the **target** account. Since `root` and `mobile` now carry the same hash, `su root` accepts exactly the password that `sudo` accepts for `mobile`. A refusal then means the typed password does not match, or the failure happened before the sync (`21:37:54`/`21:50:55`) when `root` had a different hash.
- `salt_eq=1` alone does not explain anything, since `pam_unix` compares whole crypt hashes, not salts.

### 4. `fgrep` and `bash`

- `/usr/bin/fgrep` is a Procursus shell script whose first line is `#!/bin/bash`; it warns that `fgrep` is obsolescent and execs `grep -F`.
- `/bin/bash -> .jbroot/usr/bin/bash` resolves to `/usr/bin/bash` (same inode as the jbroot path, `ino=376485`, `Nov 10 01:00`), and `dpkg -s bash` reports `5.2.21` installed.
- Yet `/usr/bin/bash -c 'echo ok'` fails 5/5 with `No such file or directory`, even though `stat` succeeds, while executing the identical inode as `<jbroot>/usr/bin/bash -c 'echo ok'` prints `bash-ok`. A shell reports that message when the interpreter or a loaded dylib is missing.
- The strings support that: `bash` references `/usr/lib/libcharset.1.dylib`, `/usr/lib/libiconv.2.dylib`, `/usr/lib/libvrootapi.dylib` and a literal `/usr/lib/dyld`, while `su` references `@loader_path/.jbroot/usr/lib/libvrootapi.dylib`. `libcharset.1.dylib` and `libiconv.2.dylib` are **not present** in the `/usr/lib` view, and no package owns `/usr/lib/libiconv.2.dylib`. `su`'s own dependencies (`libpam.2`, `libcrypt.2`, `libiosexec.1`, `libvrootapi`) are all present.
- Consequence: any `#!/bin/bash` script (`fgrep`, `bashbug`, and others) breaks with `bad interpreter`/`No such file or directory` until `libiconv`/`libcharset` are restored. **Classification of this last step is unverified**: the file's existence is live-read-only evidence, the dependency attribution is static (strings + `ls`) and needs one `DYLD_PRINT_LIBRARIES` run or a `bash -x` trace to confirm.

## Follow-ups

1. **`finalize` sync semantics (needs a decision, not a blind change):** the sync copies `mobile`'s hash to `root`, so `root` and `mobile` can never have distinct passwords afterwards, and `BAK` is deleted on exit (only the predeploy copy survived). If a later run sees `root` unlocked it reports `OK:already-unlocked`, so it will not overwrite a custom root password, but it also will not notice `root` and `mobile` sharing one secret.
2. **`su -` is a separate defect:** the Round 6 report documented `su: failed to create session.` from `setaudit_addr` failing even as `root`, so `su -` fails independently of passwords.

## Minimal discriminating tests (read-only, to run later with operator approval)

1. `id; su mobile -c id; su root -c id` from a `mobile` SSH/PTY session, typing the same password `sudo` accepts. If `su mobile` succeeds and `su root` fails, the databases disagree; if both succeed, the earlier refusal was pre-sync.
2. `DYLD_PRINT_LIBRARIES=1 /usr/bin/bash -c true` (or `dyld_info`-free equivalent) to confirm the `libiconv`/`libcharset` dependency, and `dpkg -s libiconv` to see whether the package is present but unlinked.

## Classification of claims

- `live-read-only`: file timestamps/inodes/modes, backup exists, hash-equality booleans, group membership, PAM/sudoers text, `id` output, bash inode identity and its successful exec via the jbroot path.
- `static`: `finalize.sh` line references, `pwd_mkdb` being the regenerator, `pam_unix` owning the `UNIX authentication refused` string, `sudoers.d/procursus` contents, bash's dylib string table.
- `unverified-hardware`: exact password values, which triggering command wrote the files, bash's precise missing-library failure.
