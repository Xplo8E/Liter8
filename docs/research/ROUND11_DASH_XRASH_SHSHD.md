# Round 11: `dash` half-install, Xrash stale cache, `us.diatr.shshd` EX_CONFIG

Read-only research. Nothing was reinstalled, repaired, deleted, restarted or
rebooted, no package manager ran, and no daemon was kicked. The only repo change
is this report.

No serial, UDID, ECID, IMEI, pairing record or hostname is recorded here. The
RootHide bootstrap directory is written `<jbroot>` (primary) and `<appgroup>`
(its dual-container AppGroup `var`), passwords are written `<HASH>`.

Evidence classes: **[HW]** measured on the device this session, **[LOG]** device
log/journal text, **[STATIC]** host-side source or binary reading, **[INFER]**
reasoned from evidence, **[UNVER]** not checkable read-only.

## Device and scope

| item | value |
| --- | --- |
| device | iPhone XS Max (`iPhone11,6`, `d331pap`, A12/T8020) |
| userland / kernel | iPhone OS 27.2.1 (24B156) on `Darwin 24.6.0` `PATCHED_ARM64_T8020` |
| shell | `tools/sshdev` (root over the USB SSH tunnel), translated RootHide view |
| prior research | `ROUND10_PROACTIVE_DAEMONS_SYS.md` (F1, F3, F7, F8), `ROUND9_XRASH_AND_CRASHES.md`, `ROUND8_VAR_MOBILE_VIEW.md` |

Read-only commands used: `dpkg -s/-L/-V/-S/--audit`, `apt-cache policy`,
`apt-get --print-uris`, `launchctl print`, `ls`, `readlink`, `test`,
`md5sum`, `grep` over the launchd journal, `cat` of the Xrash state files and the
`xrashd`/`Xrash`/`shshd` images to `/tmp` on the host for parsing.

Note on `ROUND10` F1: it says `/rootfs` exists as a real root. On this boot
`/rootfs` is **not** present [HW]; the merged real root is `/` and the translated
jbroot view is reached through `<appgroup>/.jbroot`. Everything below was
re-measured in both views instead of relying on `/rootfs`.

## Verdict

| finding | severity | state |
| --- | --- | --- |
| F1 `dash` half-installed: `/usr/bin/dash` absent, `/bin/sh` and `/usr/bin/sh` dangle | high | root cause narrowed; not yet proven which step deleted it |
| F2 `xrashd` metadata cache stale (689 rows, one write) | low | cause found: the daemon no longer rewrites it |
| F3 `us.diatr.shshd` `EX_CONFIG` 78 | low | **root cause proven** from the launchd journal |
| F4 the two `/var` trees: translated shell sees 11 entries, kernel sees 168 | medium | correction to R10 F8, see §4 |

## 1. `dash`

### 1.1 Package state [HW]

```text
dpkg -s dash   -> Essential: yes, Status: install ok installed, Version: 0.5.12
dpkg -L dash   -> ./usr/bin/dash, ./usr/share/doc/dash/COPYING,
                  ./usr/share/man/man1/dash.1.zst,
                  /bin/sh -> /usr/bin/dash, /usr/bin/sh -> /usr/bin/dash
dpkg -V dash   -> missing /usr/bin/dash
                  missing /bin/sh -> /usr/bin/dash
                  missing /usr/bin/sh -> /usr/bin/dash
```

The package database is intact (`<jbroot>/Library/dpkg/info/dash.{list,md5sums,
preinst,postinst,postrm}` all exist, dated Nov 10). `dash.md5sums` records
`3454eb1615d729658dce9fd68ac5e208  usr/bin/dash`; the man page and COPYING match
their recorded mtimes (Nov 5 / Dec 2022), so only the binary is gone, not the
whole package.

`apt-cache policy dash` shows the installed 0.5.12 is also the candidate
(`https://roothide.github.io/procursus iphoneos-arm64e/1900/main`), so a
reinstall would fetch the same package:

```text
'https://roothide.github.io/procursus/pool/main/iphoneos-arm64e/1900/dash/dash_0.5.12_iphoneos-arm64e.deb'
  dash_0.5.12_iphoneos-arm64e.deb 84030 MD5Sum:b6a9fa5b6aa6df1be5c9afb6b0c0b6b4
```

There is no cached `.deb` on the device (`<jbroot>/var/cache/apt/archives/`
is empty apart from `lock`/`partial`), so a repair needs the network or a
host-side copy of the package.

### 1.2 What the links are

Both `/bin/sh` and `/usr/bin/sh` are `-> .jbroot/usr/bin/dash`. The intended
resolution is:

```text
/bin/sh -> <jbroot>/bin/.jbroot -> <jbroot>/  -> usr/bin/dash
```

RootHide's `libroot` patches path lookups in jailbroken processes. Two views
result:

| path | translated shell (GNU tools, this session) | kernel / Apple tools (untranslated) |
| --- | --- | --- |
| `/bin/sh` | link -> `/usr/bin/dash` (dangling) | `-rwxr-xr-x 1043792 /bin/sh` (stock iOS bash 3.2.57) |
| `/usr/bin/sh` | link -> `/usr/bin/dash` (dangling) | absent |
| `/bin/bash` | link -> `/usr/bin/bash` (exists) | absent |
| `<jbroot>/usr/bin/bash` | real file, 785376, runs (`GNU bash 5.2.21`) | same file |
| `<jbroot>/usr/bin/dash` | **absent** | **absent** |

So `/bin/sh` works only through the kernel path, which resolves to the stock
firmware shell; every `#!/usr/bin/sh` or `/bin/dash` exec fails with ENOENT in
both views. `/usr/bin/bash` and `/bin/bash` fail for the same reason: the
translated path `/usr/bin/bash` is the jbroot link target, but the kernel-side
`/usr/bin/bash` does not exist, so an exec from a non-translated process (or a
script interpreter exec) cannot reach it. `<jbroot>/usr/bin/bash` runs [HW].

`dash` links `@rpath/libiosexec.1.dylib`, `@rpath/libedit.0.dylib`,
`/usr/lib/libSystem.B.dylib` [STATIC, from `device/bootstrap_1900.tar.zst`:
`./var/jb/usr/bin/dash` is present in the shipped tarball, 189792 bytes]. The
shipped tarball's `dash` md5 is `6285fcb9...`, not the device's recorded
`3454eb16...`, so the tarball and the installed package came from different
builds; the tarball is not proof of the installed bytes, only that a `dash`
binary is part of the bootstrap.

### 1.3 Why it is missing (narrowed, not proven)

Ruled out [HW]/[STATIC]:

1. **Not Liter8 symlink normalization.** `device/roothide_fixlinks.py` only
   rewrites symlinks; it never unlinks a regular file. The installed on-device
   `roothide-fixlinks` shell script (312 lines, `<jbroot>/usr/libexec/liter8/`)
   only does `rm -f "$link" && ln -s` on symlinks. Neither names `dash`.
2. **Not a `var` cleaner.** No Liter8 `varClean` list contains `usr/bin/dash`.
3. **Not a diversion leftover.** `dpkg-divert`'s database has no `diversions`
   file, and no `sh.disabled` exists in either tree, although `dash.preinst`
   diverts `/bin/sh` and `/usr/bin/sh` to `*.disabled` on install. Both `sh`
   links exist as package files, so the diversion state is consistent.
4. **Not the bootstrap markers.** `.installed_usbl8r` (Dec 18), `.procursus_strapped`,
   `.thebootstrapped` are present; the bootstrap itself is complete.

Remaining candidates [INFER], in order:

1. **A file-name-based cleaner (iCleaner Pro).** `iCleaner` is installed, its
   `usr/bin/zz_ic` setuid helper appears in `<jbroot>/usr/bin` dated Dec 20
   17:26, and an iCleaner crack dylib is loaded. iCleaner's "junk" lists target
   shell leftovers by name. `dpkg -V` reports 28 missing entries across many
   packages (system-cmds, uikittools, bash, ca-certificates, dash), which is the
   shape of a cleaner, not a single broken package.
2. **A `dpkg` run while `dash` was in a diverted state.** The Dec 21 21:15
   `com.roothide.patcher 2.1.4-1+debug` install (replacing
   `wiki.qaq.umbra.patcher 3.0-2`) ended with
   `Error: Sub-process /usr/bin/dpkg returned an error code (2)` twice, and
   `com.roothide.patcher` is left `install ok unpacked`. A failed maintainer
   script can leave files missing, but `dash` was not part of that transaction.
3. **A manual delete.** No evidence either way.

What would settle it: the dpkg log is gone (`<jbroot>/var/log/dpkg.log*` does
not exist; only `apt/history.log` survives and it has no `dash` line), so the
answer has to come from a fresh-bootstrap comparison or from iCleaner's own log
on a controlled run.

### 1.4 Proper fix (design, not applied)

The package is the source of truth, so the fix belongs in `device/finalize.sh`
next to the existing dash guard (`device/finalize.sh:400-445`, added in
`a225879`), which today only warns:

1. **Make it a hard failure in `--check`** (it already sets
   `FINALIZE_INCOMPLETE=1`) and in the apply path: `dpkg -V dash` shows a missing
   `/usr/bin/dash` -> `apt-get install --reinstall -y dash` from the configured
   Procursus repo, then re-verify `dpkg -V dash` is empty. Keep the network need
   explicit (no offline `.deb` cache exists).
2. **Add a safe repair command** (`fw finalize --repair-shell` or similar) that
   runs the same reinstall, then the self-test
   `/usr/bin/sh -c true && /bin/sh -c true` and
   `[ "$(readlink -f /bin/sh)" = "$(readlink -f /usr/bin/sh)" ]`.
3. **Extend `roothide_fixlinks`'s dangling check** so a link counts as dangling
   when its resolved target is absent even though the kernel path resolves one
   level up: today `/bin/sh` is reported healthy (`--check` exits 0) while its
   documented target `<jbroot>/usr/bin/dash` is gone.
4. **Do not hand-create `/usr/bin/dash`** by copying the bootstrap tarball's
   binary: it is a different build from the installed package (different md5),
   and dpkg would then hold a file it does not own.

Do not run any of this live without operator direction: a reinstall executes
`dash.postinst` (`add-shell /usr/bin/dash`) and rewrites the `/bin/sh` and
`/usr/bin/sh` links.

## 2. Xrash metadata cache

### 2.1 State [HW]

| item | value |
| --- | --- |
| package | `wiki.qaq.xrash` 0.5.10 |
| daemon | `<jbroot>/usr/libexec/xrashd`, `runs 6`, `last exit 0`, currently not running |
| cache | `<jbroot>/User/Library/Caches/wiki.qaq.xrash/ReportMetadata.sqlite`, 421888 bytes, mtime Dec 20 09:24 |
| schema | `reports(path TEXT, header BLOB, reason, last_seen REAL)`, `maintenance(last_cleanup REAL)` |
| rows | 689, all `last_seen` in one write (2026-12-20 09:24), 688 under `/private/var/mobile/Library/Logs/CrashReporter` |
| notice store | `<jbroot>/var/lib/xrashd/notice.plist`, 10411 bytes, mtime Dec 22 01:43, 115 announced, cursor `2026-12-21 18:43`, 3 unread |
| launchd | `WatchPaths` = `/private/var/mobile/Library/Logs/CrashReporter`, `/private/var/root/Library/Logs/CrashReporter`, `/Library/Logs/CrashReporter`; spawned on demand, clean exit 0 |

The database is a single snapshot, not an incrementally updated index: all 689
`last_seen` values are identical, and 109 of the 115 announced reports are not in
it at all.

### 2.2 Cause

`xrashd` (the daemon, 693824 bytes, no `sqlite` string) only produces
announcements; the Swift metadata cache lives in the **Xrash app**
(`Xrash.app/Xrash`, 5.7 MB, links `/usr/lib/libsqlite3.dylib`, contains
`wiki.qaq.xrash/ReportMetadata.sqlite` and `XrashClient.ReportMetadataCache`).
So the cache is stale because the app has not been launched since Dec 20 09:24,
which is the normal consequence of an on-demand GUI app [STATIC]/[INFER], not a
daemon defect. The daemon's own state (`notice.plist`) is current.

The watched directories are correct: as a real-root process `xrashd` sees the
kernel paths, where 86 `.ips` files exist in
`/private/var/mobile/Library/Logs/CrashReporter` (newest Dec 22 01:43) [HW].

### 2.3 RootHide-aware fix

Nothing is broken in the plist or links, so no RootHide fix is needed for the
daemon. Two optional improvements:

1. Add the system diagnostic store
   `/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.osanalytics/DiagnosticReports`
   (712 files) to `WatchPaths` - an upstream Xrash decision, not a Liter8 one.
2. In the runbook and `device/shell/zshrc` (`crashes` alias), use
   `/private/var/mobile/Library/Logs/CrashReporter` (kernel path), not
   `/var/mobile/...` from the translated shell (see §4).

## 3. `us.diatr.shshd` EX_CONFIG 78

### 3.1 Root cause [LOG, proven]

The launchd journal at the Dec 21 21:25 boot:

```text
(user/501/us.diatr.shshd [4034]) <Warning>: Could not find and/or execute program
  specified by service: 2: No such file or directory:
  /var/containers/Bundle/Application/.jbroot-<HEX>/bin/sh
(user/501/us.diatr.shshd [4034]) <Error>: Service could not initialize:
  access(/var/containers/Bundle/Application/.jbroot-<HEX>/bin/sh, X_OK) failed
  with errno 2 - No such file or directory,
  error 0x6f - Invalid or missing Program/ProgramArguments
(user/501/us.diatr.shshd [4034]) <Notice>: xpcproxy exited due to exit(78)
```

`EX_CONFIG 78` is `xpcproxy`'s code for "Program is not accessible/executable",
not shshd's own exit. launchd resolves `<jbroot>/bin/sh` in the kernel view: the
link `-> .jbroot/usr/bin/dash` is followed to `<jbroot>/usr/bin/dash`, which is
missing (§1). The daemon never starts, so the wrapper is never reached.

Second layer, if `Program` were fixed: the job's `PATH` is
`/usr/bin:/bin:/usr/sbin:/sbin` and `ProgramArguments` is
`[/usr/bin/sh, /usr/libexec/shshd-wrapper]`. Neither `/usr/bin/sh` nor
`/usr/libexec/shshd-wrapper` exists in the kernel view (the wrapper lives only at
`<jbroot>/usr/libexec/shshd-wrapper`, and a shell started from `<jbroot>/bin/sh`
cannot see it: `No such file or directory`) [HW]. Even the stock `/bin/sh`
(bash 3.2) would then run the wrapper's `#!/bin/sh` against the kernel view.

The `shshd` package itself (1.1.1.1) is intact apart from the plist:
`usr/sbin/shshd` and `usr/libexec/shshd-wrapper` md5 match `shshd.md5sums`
(`4c878d9b...`, `dea431fd...`) [HW]. `usr/sbin/shshd` is setuid `-rwsr-xr-x 0:0`
with `platform-application`, `task_for_pid-allow`, `get-task-allow`,
`no-container`, `skip-library-validation` [HW/STATIC via `ldid -e`], so it does
not need a shell or a wrapper.

### 3.2 The plist is patched

The installed plist (`695` bytes, mtime Dec 21 21:25) has md5
`b20f5509d75793fd9a7adff91e5ee1f4` while `shshd.md5sums` records
`2e0b78192847f122d11ff831327305de`; it also carries `__Patched = true`, and
`Program`/`ProgramArguments` were rewritten to the absolute `<jbroot>` paths by
RootHide's patcher. `dpkg -V` lists it as an `??5??????` mismatch [HW].

### 3.3 Proper fix (design, not applied)

Make the job depend on nothing that resolves differently in the two views:

- **A (preferred):** `Program = <jbroot>/usr/sbin/shshd`, no `ProgramArguments`
  wrapper. The binary is setuid and entitled and needs no shell. This is what
  the package's own intent looks like: `shshd-wrapper` is only
  `#!/bin/sh\nexec /usr/sbin/shshd $@`.
- **B:** keep a wrapper but make it absolute and jbroot-relative
  (`exec /var/containers/Bundle/Application/.jbroot-<HEX>/usr/sbin/shshd "$@"`),
  `ProgramArguments[0]` equal to `Program`, and `PATH` including
  `<jbroot>/usr/bin:<jbroot>/usr/sbin`.
- The change belongs in the Liter8 bootstrap patcher (`device/roothide_fixlinks.py`'s
  launch-daemon scan or `device/install_bootstrap.sh`), not a hand edit, because
  the plist is owned by `shshd` and rewritten on each patch.
- **Verification:** `launchctl print user/501/us.diatr.shshd` shows
  `last exit code = 0` (or the daemon stays running), and the journal has no
  `access(...) failed` line.

Fixing §1 (dash) alone clears layer 1 but not layer 2, so both are needed.

## 4. Correction: the two `/var` trees

`ROUND10` F8 says the jbroot view of `/var/mobile/Library` is missing `Logs`.
Re-measured [HW]:

| path | translated shell (GNU `ls`) | kernel / Apple `ls` |
| --- | --- | --- |
| `/private/var` | `-> <appgroup>/var` (symlink) | real dir, inode 2 |
| `/private/var/mobile/Library` | 11 entries, inode 383315 | 168 entries, inode 18255 |
| `/private/var/mobile/Library/Logs` | absent | 16 entries |

So the divergence is not only the AppGroup split: **`/private/var` itself is rewritten to
`<appgroup>/var` for translated processes**, and `<appgroup>/var/mobile/Library`
is a 11-entry skeleton (`Application Support`, `Caches`, `Cookies`,
`HTTPStorages`, `Preferences`, `RootHide`, `Saved Application State`,
`SplashBoard`, `WebKit`, `l8acm.master`, `pkgmirror`) with no `Logs`. Any
translated-shell check of `/var/...` is therefore unreliable; use the
`/private/var` kernel path from an untranslated tool, or the absolute
`<appgroup>` path.

Related [HW]: the translated shell's `/usr/bin` and `/bin` are the jbroot's own
(251 entries in `<jbroot>/usr/bin`), while the kernel's `/usr/bin` holds 30
firmware tools and `/bin` the 5 stock ones (`sh` = bash 3.2.57). This is the
documented two-tree design (`ROUND10_ICLEANER_PRO_TRACE.md` §1.3), restated here
because it explains every "exists in one view, not the other" result above.

## 5. Not verified / open

- What deleted `<jbroot>/usr/bin/dash`: no dpkg log, no iCleaner log examined.
  A controlled test (fresh bootstrap -> run iCleaner once -> `dpkg -V dash`) is
  the smallest discriminating check.
- Whether `<appgroup>/var/mobile/Library` is meant to be a skeleton or a shadow
  of the real directory (RootHide upstream behaviour) - needs upstream
  `DOBootstrapper.m` reading, not this device.
- `notice.plist` was read but its per-entry format is a plain path list; no
  timestamps per entry could be recovered.
- Side observation, outside this slice: four files
  (`<jbroot>/etc/{master.passwd,passwd,pwd.db,spwd.db}`) were rewritten at
  08:33:41 during this session, and none of the commands in this slice writes
  files. Other Round 11 sessions run in parallel on the same checkout, so this
  was not attributable from here. `etc/master.passwd` already differed from
  `base.md5sums` before that (`l8roothide rerandomize` updates it by design,
  `ROOTHIDE_MODE.md:161`).
