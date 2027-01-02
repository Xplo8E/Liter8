# `/private/var/mobile` view in a RootHide normal boot

Sub-question of ROUND8 candidate A (`docs/research/ROUND8_DEVICE_HUNT_APPS.md`).
Read-only SSH investigation on the normally booted RootHide device. No code was
changed, no system daemon was signalled, nothing was written outside `/tmp`.

Question: is `/private/var/mobile` resolving to a jbroot skeleton a real
user-facing defect, a harmless artifact of the SSH shell's path view, or the
expected RootHide design?

Answer: **expected design, for the SSH/jbroot shell. It is not a daemon
redirection and not a user-facing defect.** The one real, low-severity
consequence is that the SSH shell's `/var` is a separate tree from Apple's `/var`.

## 1. What the shell actually is

`/` in this shell is the jbroot, not the system root:

```text
ls -la /
  .jbroot -> .
  rootfs        drwxr-xr-x  19 root wheel     # the real system root
  var -> private/var
  tmp -> var/tmp
  private/var -> /rootfs/private/var/mobile/Containers/Shared/AppGroup/.jbroot-<hex>/var
  private/preboot -> /rootfs/private/preboot
```

Every jailbreak-provided binary the shell starts is a PIE executable whose
`dyld` realpath/exec path resolves into `/.jbroot/...`, i.e. `/<real path>`
(`/bin/sh -> .jbroot/usr/bin/dash`). A process started that way resolves
absolute paths against the jbroot. The same trick makes
`/var/containers/Bundle/Application/.jbroot-<hex>` a *real directory* that is
really the jbroot itself (`[ -L ]` says no, `ls -l` shows `-> /`).

`dbin` already relies on this: the `.jbroot`/`rootfs` layout is the same one
`device/payload-roothide/Patcher.app/patch.sh` rewrites package scripts for
(`s| /private/| /rootfs/private/|`, `s| /var/| /rootfs/var/|`), and
`device/setup_shell.sh:201-202` states it explicitly:

> Procursus-roothide binaries (cp, chmod, sha256sum, zsh) redirect /var/* into
> <jbroot>/var/* unless prefixed with /rootfs, while System /bin/sh uses /var/*.

Concrete shell facts: `pwd` is `/private/var/root`, `getent passwd root` reports
home `/var/root`, and `test -L /private/var` returns false because it is resolved
relative to the jbroot.

## 2. The jbroot `/var` is the RootHide AppGroup split, not a mirror

`device/install_bootstrap.sh` (`setup_roothide_dual_container`) creates these
links (primary is the Bundle/Application jbroot, secondary the AppGroup one):

```text
<primary>/private/var  -> <secondary>/var
<primary>/var          -> private/var
<primary>/tmp          -> var/tmp
<secondary>/.jbroot     -> <primary>
```

`<AppGroup>/var` is a RootHide-owned writable tree (`backups cache db lib log
mobile preferences root run spool tmp vm`). It is not a copy of the Data
volume, so anything Apple stores under `/var` outside the entries that are
explicitly bridged back is simply not visible there:

- bridged to the real tree: `containers`, `mobile/Containers`, `mobile/Documents`;
- not bridged: `mobile/Media`, `mobile/Library/SMS`, `dropbear`, and most of
  `mobile/Library`.

The `mobile/Library` "skeleton" is populated by jbroot-scoped processes only:
`Preferences` (`com.liter8.passcode.db`, `com.roothide.RootHideConfig.plist`),
`Caches` (Sileo, irisin, Inspector, iGhostVT, TrollStore Lite, xrash),
`SplashBoard/Snapshots` (same app set), `RootHide`, `pkgmirror`. None of it is
written by Apple daemons.

## 3. Daemons are not redirected

Measured on the real Data volume (`/rootfs/private/var`):

| Evidence | Real Data volume | jbroot view |
| --- | --- | --- |
| `mobile/Library` entries | 167 | 10 |
| `mobile/Library/Preferences` entries | 602 | 3 |
| newest `Preferences` entry | `com.apple.das.fairscheduling.plist`, live | `com.liter8.passcode.db`, 09:39 |
| `mobile/dropbear.log` | 2 MB, still growing | absent |
| `mobile/jbboot.log`, `mobile/ddiwatch.log` | present | absent |
| `/private/var/tmp` entries | 105 | 9 |
| `/dropbear` | present | absent |

Procursus `ls` in this shell reports 10 entries for
`/private/var/mobile/Library`, so the jbroot redirect is a plain symlink walk in
userspace, not `libiosexec`/`libroothide` interception of Apple daemons (neither
library is installed in the jbroot). Stock daemons (dropbear, launchd children,
SpringBoard, `das`, `healthd`) keep writing to the real Data volume. The
`ROUND8_DEVICE_HUNT_APPS.md` candidate A phrasing "for jbroot-translated
processes" is correct; the summary line "the jailbreak view is missing most of
`/private/var/mobile`" reads as a daemon problem and should be narrowed.

## 4. Severity

- **Not a defect for apps or daemons.** No evidence that any Apple daemon or user
  app loses Documents/Media/Library, Messages, or photo thumbnails because of
  this. Messages, Preferences and `Media` on the real volume are current.
- **SSH-shell confusion, P3.** In a jbroot shell, `/var/mobile/...` and
  `/var/tmp` refer to different trees than Apple's, so `sms.db` "exists" but
  cannot be opened, and a file written to `/tmp` is not under Apple's
  `/private/var/tmp`. The documented rule is to prefix `/rootfs` (or `/jbroot`
  in the `dbin` layout) for Apple paths. Debugging scripts run through this
  shell inherit the caveat, which can produce false "missing file" findings.
- The earlier "probe-then-open disagreement" for `sms.db` is this same
  directory-vs-file asymmetry (`[ -e ]` on the directory succeeds, `open` on the
  file inside it fails), not a vnode cache race.

## 5. Proper fix if the confusion is worth removing

No code change is required to make the device work. If the operator wants the
SSH shell to behave like Apple's, the smallest change is in
`device/setup_shell.sh` / `device/shell/zshrc`: add a shell function or alias
(e.g. `avar`) that prefixes `/rootfs` for paths under `/var`, and print a one-line
banner when the shell is in a RootHide jbroot. Changing the jbroot `/var` symlink
is not an option, because RootHide's own binaries need `<jbroot>/var` to mean the
AppGroup tree.

Discriminating test after any such change: in one SSH session, compare
`ls /var/mobile/Library | wc -l` (Apple tree) with
`ls /rootfs/var/mobile/Library | wc -l` (must be equal), and
`readlink /private/var` (must stay the AppGroup path for jbroot binaries).

Separate, out of scope, still open: the app-context probe-then-open failures for
`/System/Library/Frameworks/UIKit.framework` and
`/Applications/MobileSMS.app/Info.plist` (ROUND8 candidate B). They are not
explained by this path view and were not investigated here.

## 6. What was not verified

- Per-process `readlink` of `/private/var` inside individual daemons (no
  `proc_pidinfo` string dumping tool was available; `launchctl procinfo` does not
  print a root directory). The write-side evidence above stands in for it.
- Whether any third-party tweak resolves `/var/mobile/Library/...` through the
  jbroot view and therefore misses a real preference or database. That would
  affect only tweaks, and needs one tweak under test to prove.
- Any chroot or per-service namespace: the repo contains no `chroot` call
  (`grep -rn chroot device/ scripts/ Sources/ docs/ Tests/` is empty).
