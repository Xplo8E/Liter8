# Round 12: Settings General rows (Userspace Reboot / Jetsam Multiplier) and stale `lhookctl`

Scope: read-only research on the operator's `iPhone11,6` (`d331pap`, A12) running
iOS 27.2.1 (`24B156`) userland on the `22H390` (`xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020`)
boot chain, RootHide jbroot `<jbroot>`. No device files were written and no
daemon/app was restarted or killed. Paths below use `<jbroot>` in place of the
device's `.jbroot-*` directory. Evidence classes: **[HW]** live device state,
**[LOG]** archived unified log, **[STATIC]** source/binary reading,
**[INFER]** deduction.

## Verdict

| Finding | Severity | State |
| --- | --- | --- |
| 1. `l8rebootui.dylib` loads into `Preferences`, but all four hook installs fail on `24B156` (`spec=0 select=0 btn=0 action=0`). `24B156` Settings > General is the SwiftUI `SettingsExperience` `GeneralSettingsUI.GeneralSettings`/`GeneralSettingsList`; `PSGGeneralController` is no longer a `PSListController` and no longer implements `-specifiers`, `-tableView:didSelectRowAtIndexPath:`, or `-performButtonActionForSpecifier:`. Neither Settings row can be added. | High (user-visible feature missing) | root-caused |
| 2. The Jetsam row commit (`1ce85e2`) did not regress the Userspace Reboot row. Both rows sit behind the same four-failed-swizzle gate that was already dead on `24B156`. | Medium (scope correction) | root-caused |
| 3. The failure is silent: `l8_swap_any` returns `NO` without logging when `class_getInstanceMethod` returns `NULL`, so the only log line reads like an install summary and never states that the target selectors are gone. | Medium | root-caused |
| 4. `lhookctl` on PATH is stale (`<jbroot>/usr/bin/lhookctl`, Dec 18, no `jetsam` subcommand) because Round 11's live deploy placed the new binary at `/usr/local/bin/lhookctl` instead of the provisioned `<jbroot>/usr/bin/lhookctl`. | Medium (deployment path) | root-caused |
| 5. Jetsam request path (`l8rebootui` -> `/private/var/mobile/.liter8-jetsam-request` -> `pfwatch` -> `<jbroot>/etc/lhook.jetsam` -> `lhook` PID 1 spawn scaling) is wired in current binaries/source, but the UI-to-file half has never run on `24B156` because the row is absent. | High (unexercised path) | unverified end-to-end |
| 6. The old Userspace Reboot row "used to appear" only on the earlier UIKit `PSListController` Settings UI (`22H390`/iOS 18-era line); it is not demonstrably present on `24B156`, including the pre-Round-11 `l8rebootui` build. | Low (scope/history) | narrowed |

---

## Bug 1: Settings > General shows neither "Jetsam Multiplier" nor "Userspace Reboot"

### Symptom
After deploying Round 11 (`1ce85e2`), opening Settings > General shows neither
the pre-existing **Userspace Reboot** row nor the new **Jetsam Multiplier** row.

### Evidence

**[HW] Deployed dylib is the current build and its filter is correct.**

```text
# sshdev on device
$ sha256sum <jbroot>/usr/lib/TweakInject/l8rebootui.dylib
f4a79c807fc692c0c036027ab5c58a1d6f541a39c196303be5350a9f2230a264  .../TweakInject/l8rebootui.dylib
$ sha256sum device/rebootui/l8rebootui.dylib        # local repo HEAD
f4a79c807fc692c0c036027ab5c58a1d6f541a39c196303be5350a9f2230a264  device/rebootui/l8rebootui.dylib
$ strings -a l8rebootui.dylib | grep -E "Jetsam Multiplier|L8_JETSAM|Userspace Reboot"
Userspace Reboot
L8_JETSAM_MULTIPLIER
Jetsam Multiplier (Off)
Jetsam Multiplier (%dx)
Jetsam Multiplier (Unavailable)
Jetsam Multiplier
```
`<jbroot>/usr/lib/TweakInject/l8rebootui.plist` is the 456-byte repo filter
(`Filter.Executables = ["Preferences"]`, size matches
`device/rebootui/l8rebootui.plist`).

**[HW] `Preferences` is injected with the expected libraries and session.**

```text
$ ps eww -p 4073 | cut -c1-400
/Applications/Preferences.app/Preferences ... DYLD_INSERT_LIBRARIES=/usr/lib/lhook:/usr/lib/l8hybrid27.dylib
__LHOOK_ROOT=/private/var/containers/Bundle/Application/.jbroot-E8CAE29F5E2392B0
LITER8_BOOT_SESSION=4612C70B-699A-4444-B49E-AFAEF409C6C2
```
`<jbroot>/.lhook_enabled` contains the same session UUID, and `<jbroot>/etc/lhook.deny`
only lists `irisind`, `irisin-install`, `irisin-cli` (not `Preferences`).
`/usr/lib/lhook` and `/usr/lib/l8hybrid27.dylib` exist on the real root and their
SHA-256 match `device/launchdhook/lhook.dylib` (`3e364ff1…`) and
`device/hybrid27fix/l8hybrid27.dylib` (`258f11ef…`).

**[LOG] Archived unified log proves the dylib loaded and its install ran, with
every hook failing.** I reconstructed a host `.logarchive` from the device's
`/private/var/db/diagnostics/Persist/*.tracev3` plus the l8rebootui and lhook
UUIDText files (read-only copy) and ran `/usr/bin/log show --archive --info --debug`.
Every `Preferences` session where General opened logged exactly:

```text
2026-12-22 16:41:29.607 Df ...Preferences pid 14043... (l8rebootui.dylib) l8rebootui: hooked PSGGeneralController spec=0 select=0 btn=0 action=0
2026-12-22 16:51:22.160 Df ...Preferences pid 4281...  (l8rebootui.dylib) l8rebootui: hooked PSGGeneralController spec=0 select=0 btn=0 action=0
2026-12-22 20:54:32.624 Df ...Preferences pid 3995...  (l8rebootui.dylib) l8rebootui: hooked PSGGeneralController spec=0 select=0 btn=0 action=0
2026-12-23 09:56:27.752 Df ...Preferences pid 4073...  (l8rebootui.dylib) l8rebootui: hooked PSGGeneralController spec=0 select=0 btn=0 action=0
```
Command: `/usr/bin/log show --archive <archive> --info --debug --style compact | grep l8rebootui`
(archive `logdata.LiveData.tracev3` = device `Persist/0000000000000147.tracev3`,
`...014a`, `...0152`, `...015e` respectively; UUIDText files
`25/035760785E3D1084623BC9A288167D` (l8rebootui arm64e) and
`20/EA02387B6F337B873D7C140B3D5227` (lhook arm64e)).

There are **zero** `l8rebootui: ... arg count is ...` or
`... encoding is ...; not hooked` os_log_error lines around those timestamps.
In `l8_swap_any` (`device/rebootui/l8rebootui.m:311-357`), those two messages are
the only failure paths that log; the remaining `method == NULL` path returns
`NO` silently.

**[STATIC] The selector/class premise is pinned to the old OS.**
`device/rebootui/l8rebootui.m` (`l8_rebootui_install_if_ready`, around lines
848-903) resolves `PSGGeneralController` and calls `class_getInstanceMethod` for
`specifiers`, `tableView:didSelectRowAtIndexPath:`, and
`performButtonActionForSpecifier:`. All three return `NULL` on `24B156`; the log
values prove this at runtime.

`24B156` `GeneralSettingsUI` ObjC class references from the extracted DSC
binary include `PSViewController (from Preferences)`, **not** `PSListController`
(`nm -arch arm64e -m /tmp/r12logs/ext/GeneralSettingsUI`). The framework is now
Swift-heavy (`GeneralSettings`, `GeneralSettingsList`, `GeneralSettingsListState`,
`GeneralSettingsListContextProvider`, `GeneralSettingsPluginLoader`,
`StaticGeneralSettingsListItemProvider`, per-item `…ListItemProvider` classes),
and `Info.plist` declares:

```text
SettingsExperienceAttributes => { FullyQualifiedSettingsExperienceName = "GeneralSettingsUI.GeneralSettings" }
```

`/Applications/Preferences.app/Preferences` (on the mounted 24B156 rootfs)
contains `SettingsApp.GeneralSettingsListItemProvider` and the strings
`settingsExperiencePlugin`, `/System/Library/PrivateFrameworks/Settings/GeneralSettingsUI.framework`,
and `Detail content is settingsExperiencePlugin, proceeding with URL resolution`.
Its linked frameworks are `Settings.framework`, `SettingsHost.framework`,
`SettingsHostUI.framework` (not `GeneralSettingsUI`), so `GeneralSettingsUI` is
dlopened as a SettingsExperience plugin when General opens. That is exactly when
the deferred `l8_image_loaded` callback ran and logged the `spec=0` line.

`l8_rebootui_install_if_ready` only latches `gL8HooksInstalled` when
`okSpec && (okSelect || okBtn) && okAction`. With all four zero it never latches,
`l8_specifiers` is never swapped, `l8_didSelectRowAtIndexPath` /
`l8_performButtonActionForSpecifier` are never swapped, and `class_addMethod` for
`l8_rebootRowAction:` / `l8_jetsamRowAction:` is skipped because
`(okSelect || okBtn)` is false. Therefore **neither** row can ever be appended.

The `l8_jetsamRowAction` addition in `1ce85e2` is gated behind the same
`(okSelect || okBtn)` condition; it never runs. `l8_specifiers` was simply never
reached. `git show 1ce85e2^:device/rebootui/l8rebootui.m` already used the same
three legacy selectors; the pre-Round-11 build is equally dead on `24B156`.

**[INFER] Why the row "used to appear".** The row can only appear where
`PSGGeneralController` is still a `PSListController` with `-specifiers`
(iOS 15-18 / `22H390`-era UIKit Settings). Searches of the retained logs
(`Persist/0000000000000128.tracev3` .. `0145`, Dec 21 19:37 to Dec 22 15:23,
before the Round 11 deploy) found no `l8rebootui` log entry at all, so the
old row's last verified appearance cannot be dated from retained logs; the
mechanism for it (legacy `PSListController`) is gone in `24B156`.

### Root cause
`l8rebootui.dylib` targets the pre-iOS 27 `PSGGeneralController` `PSListController`
API. On `24B156`, Settings > General is the SwiftUI `SettingsExperience`
`GeneralSettingsUI.GeneralSettings` with `GeneralSettingsList` item providers
hosted by `Settings`/`SettingsHost`, and `PSGGeneralController` has lost the
three legacy selectors. `l8_rebootui_install_if_ready` silently installs zero
hooks, never reaches `l8_specifiers`, and both the existing and new rows
disappear together. `1ce85e2` is not the regression; it is a second passenger on
the pre-existing dead hook.

### Proposed fix
Two layers, smallest first:

1. **Small, definitely-correct diagnostic and guard change** in
   `device/rebootui/l8rebootui.m`:
   - `l8_swap_any`: when `method == NULL`, emit an explicit `os_log_error`
     (including target name and class) instead of returning `NO` without a log.
   - `l8_rebootui_install_if_ready`: after the swap attempts, when
     `okSpec` is false, log the selected Settings backend and that the target
     class lacks `-specifiers` (no silent claim of hooks); do not set
     `gL8HooksInstalled`. Keep `l8_is_watched_image` as-is for the legacy path.
2. **Restore the rows on `24B156` with a new SettingsExperience backend at the
   owning layer (`device/rebootui/l8rebootui.m`)**, selected at runtime by
   capability check (`class_getInstanceMethod(generalCls, "specifiers") != NULL`
   -> old UIKit backend; `NULL` -> iOS 27 backend):
   - Keep the existing request-file protocol and alert code
     (`l8_present_reboot_alert` / `l8_present_jetsam_alert`,
     `l8_write_jetsam_request`, `l8_write_reboot_request`) unchanged.
   - Add two entries in the `GeneralSettingsUI.GeneralSettings` SwiftUI list
     provider composition (`GeneralSettingsListState` /
     `GeneralSettingsList`, or the `SettingsHost`
     `sectionProviders`/`itemProviders` seam it consumes) with stable IDs
     (`L8_USERSPACE_REBOOT`, `L8_JETSAM_MULTIPLIER`) and action callbacks that
     call the existing alert functions. This is a semantic provider-list hook
     (named Swift/ObjC classes and item descriptors), not a raw code offset or a
     hardcoded per-build instruction address; fail closed if the provider
     surface or its Swift ABI is absent.
   - Do not perform Swift vtable patching blindly; exact Swift symbols/protocol
     witness entry on `24B156` are **unverified** here: the extracted framework
     only exposes the class names above, and an exact provider method needs a
     local Swift/LLDB/symbol check before implementation. If the project does
     not want a Swift-ABI dependency, the only correct alternative is to stop
     advertising a Settings row on `24B156` and expose the two actions through
     the existing CLI (`lhookctl jetsam set <1..5>`, `l8reboot` /
     `fw userspace-reboot`) while the backend is designed. Do not fake a row.

### Regression risk
- A new hook into the SwiftUI SettingsExperience can crash `Preferences` if it
  touches the Swift list while it is being built; must stay fail-closed and
  never abort the Settings process. The old eager image-callback bug that hung
  Preferences is why the current code watches `GeneralSettingsUI`; keep that
  single-registration behavior (`856af4c`).
- Keep the `l8_is_preferences_process()` and sandbox write gates unchanged; do
  not weaken them to make the new backend work.
- Existing host self-tests in `Tests/l8rebootui-tests.py` exercise a mock
  `PSGGeneralController` that still implements the old selectors; add a negative
  case where the mock lacks `-specifiers`/`didSelectRow`/`performButtonAction`
  and assert zero hooks / explicit log / no row. Keep the existing tests green
  on the legacy mock path.
- `l8_specifiers` / `l8_present_*` request-file protocol must remain identical
  so `pfwatch` behavior is unchanged.

### Smallest discriminating on-device test
Open Settings > General while streaming `l8oslog --debug` (or inspect the archived
log) and read the single line from `l8rebootui`:
- current failure: `l8rebootui: hooked PSGGeneralController spec=0 select=0 btn=0 action=0`
  (no row anywhere in General);
- after a legacy-path fix on an older Settings build: `spec=1 select=1 btn=1
  action=1`;
- after the iOS 27 backend: a new backend-specific log from `l8_rebootui`
  naming the SettingsExperience provider plus both rows visible at the bottom of
  Settings > General.

---

## Bug 2: `<jbroot>/usr/bin/lhookctl` is stale and has no `jetsam` subcommand

### Symptom
`lhookctl` resolved on the device shell is the Dec 18 binary with only
`enable|disable|status` and `blacklist`; `lhookctl jetsam …` prints usage.
`/usr/local/bin/lhookctl` (real root) is the new binary and supports `jetsam`.

### Evidence

**[HW] Live hashes and timestamps:**

```text
$ command -v lhookctl
/var/containers/Bundle/Application/.jbroot-E8CAE29F5E2392B0/usr/bin/lhookctl
$ sha256sum <jbroot>/usr/bin/lhookctl
6dee74594bf60065bfe6b96ce6a77f1da2ab59025f24e748e02c3201742f975c  .../usr/bin/lhookctl   (Dec 18 16:31)
$ ls -la /rootfs/usr/local/bin/lhookctl
-rwxr-xr-x 1 root wheel 219360 Dec 22 16:44 /usr/local/bin/lhookctl
$ sha256sum /rootfs/usr/local/bin/lhookctl
74ea69d4f7c9f7c2a0814a921b3f0030a26264ebfceab1dc7e7499bf675f04c5
$ /rootfs/usr/local/bin/lhookctl jetsam status
jetsam: multiplier=1 (default)   (rc=0)
$ lhookctl
usage: lhookctl enable|disable|status
       lhookctl blacklist <list|add|remove|check> [entry]
       lhookctl blacklist mode [blacklist|whitelist|off]
```
The new hash `74ea69d4…` equals the current repo build
`device/launchdhook/lhookctl` (built from `device/launchdhook/lhookctl.c`,
`build.sh:120`). The stale `<jbroot>/usr/bin/lhookctl` has no `jetsam` strings.

**[STATIC] Who installs where:**
- `device/sshrd_provision.sh:1687` stages `payload/lhookctl` to
  `$INJ_JBROOT/usr/bin/lhookctl.new`, verifies readback hash, chmod 0755, and
  `mv`s it over `$INJ_JBROOT/usr/bin/lhookctl` (lines 1708-1709, 1726-1729).
- `device/sshrd_hybrid_transplant.sh:813` maps runtime overlay
  `lhookctl` / `usr/bin/lhookctl` to `{jbroot}/usr/bin/lhookctl` (mode 0755,
  macho, container).
- `device/finalize.sh` and `scripts/device_roothide.py:142` invoke
  `$JBROOT/usr/bin/lhookctl` for status/enable/blacklist; no repo script
  references `/usr/local/bin/lhookctl`.
- `device/fetch_payloads.sh:794` copies the freshly built
  `launchdhook/lhookctl` into `$OUT/lhookctl`. The local
  `device/payload-roothide/lhookctl` is a stale generated staging file
  (`08916173…`, Dec 19) and is not the current source build.

**[INFER] Cause:** Round 11's live deployment put the new
`device/launchdhook/lhookctl` at `/usr/local/bin/lhookctl` (same Dec 22 16:44
timestamp as `/usr/lib/lhook` and `/usr/local/bin/pfwatch`) instead of
`<jbroot>/usr/bin/lhookctl`, the path the repo's provisioning scripts install
and the jailed shell resolves first. Full SSHRD provisioning did not re-run for
that file, so `<jbroot>/usr/bin/lhookctl` remained the Dec 18 build. This is a
deployment/state drift, not a defect in `lhookctl.c` or `sshrd_provision.sh`.

### Proposed fix
No source-code change is required for the stale file itself: copy the fresh
`device/launchdhook/lhookctl` to `<jbroot>/usr/bin/lhookctl` (0755, root:wheel),
or re-run the normal `fw provision` / `sshrd_provision.sh` path, and remove/ignore
the stray `/usr/local/bin/lhookctl` so the two trees cannot diverge. If a live
update workflow exists outside the repo, the owning deploy script must write
`<jbroot>/usr/bin/lhookctl` (or both paths) and read back its hash; `payload-roothide/lhookctl`
must be regenerated by `fetch_payloads.sh`, never hand-copied. Do not move the
native install path to `/usr/local/bin` unless every caller is changed, because
rootless mode uses `<jbroot>`/`/var/jb` mirroring.

### Regression risk
Low. Keep the existing `<jbroot>/usr/bin/lhookctl` target and its root-owned
0755 mode; do not copy `lhookctl` into a world-writable or symlinked path. After
replacement, `lhookctl status` and `lhookctl blacklist` must still behave as
before; verify hash and signature (container) as `sshrd_provision.sh` does.

### Smallest discriminating on-device test
```text
sshdev 'lhookctl jetsam status; echo rc=$?'
```
Expected after fix: prints `jetsam: multiplier=1 (default)` (or the configured
multiplier) and exits 0, instead of printing `usage:`.

---

## Bug 3 (wiring audit): is the Jetsam path wired end to end?

### Symptom / concern
The operator noted `<jbroot>/etc/lhook.jetsam` is absent and `lhookctl` on PATH
has no `jetsam` subcommand; also the new Settings row never appeared, so the
chain has not been exercised.

### Evidence

**[STATIC] Source chain is complete in the current tree:**
1. **UI writer** — `device/rebootui/l8rebootui.m`:
   `l8_write_jetsam_request` writes exactly `"N\n"` (N=1..5) with mode 0600 via
   `mkstemp` in the parent directory of `/private/var/mobile/.liter8-jetsam-request`
   and atomic `rename`, fsync, and cleans up temp on failure.
   `l8_jetsam_row_title` reads `<jbroot>/etc/lhook.jetsam` via
   `l8_jbroot_from_dso` + `l8_jbroot_join(..., "etc/lhook.jetsam")` +
   `lhook_jetsam_read_at`; absent file -> default 1 -> title `Jetsam Multiplier (Off)`.
2. **Watcher/writer** — `device/photoforce/pfwatch.m` + `pfwatch_jetsam.h`:
   `PFWATCH_JETSAM_REQUEST_PATH = /private/var/mobile/.liter8-jetsam-request`;
   checks owner uid 501 (mobile), regular file, nlink 1, no group/other write,
   size <= 8; unlinks before apply; parses exactly `1..5` optional newline with
   `lhook_jetsam_parse_buffer`; writes `<jbroot>/etc/lhook.jetsam` via
   `lhook_jetsam_write_at` (root:wheel mode 0644, atomic rename, mkdir etc).
   `pfwatch_jetsam_check_once` also runs its own kqueue dir watch on
   `/private/var/mobile` and has an isolated 2s poll gate.
3. **Consumer** — `device/launchdhook/lhook.c`:
   `lhook_jetsam_cached_multiplier(jbroot)` reads `etc/lhook.jetsam` with a
   stat-keyed cache (lines 1342-1415); in PID 1's `posix_spawn` wrapper
   (`spawn_common`, lines 1554-1572), after `real()` succeeds and only when
   injection is active/target not denied, it applies
   `lhook_jetsam_apply(*pid, mult)` through `memorystatus_control`
   `SET_MEMLIMIT_PROPERTIES`, skipping `POSIX_SPAWN_SETEXEC`.
4. **CLI** — `device/launchdhook/lhookctl.c`: `jetsam status|set 1..5|reset`
   (lines 650-737) uses the same `lhook_jetsam_read_at` / `lhook_jetsam_write_at`.

**[HW] Deployed binaries match current sources and contain the wiring:**

```text
# real-root files
$ sha256sum /usr/lib/lhook                  -> 3e364ff1… == device/launchdhook/lhook.dylib
$ sha256sum /usr/local/bin/pfwatch          -> 2e579b66… == device/photoforce/pfwatch
$ sha256sum /usr/local/bin/lhookctl         -> 74ea69d4… == device/launchdhook/lhookctl
$ ps aux | grep pfwatch
root  44 ... /usr/local/bin/pfwatch
$ strings pfwatch | grep jetsam
/private/var/mobile/.liter8-jetsam-request
etc/lhook.jetsam
[pfwatch] jetsam: applied multiplier %d
[pfwatch] jetsam rejected: %s (%d: %s)
$ strings lhook | grep jetsam
etc/lhook.jetsam
hw.jetsam_properties_product_type
```
`lhookctl jetsam status` (new binary) reports `multiplier=1 (default)`, i.e.
`<jbroot>/etc/lhook.jetsam` is correctly absent/default. `<jbroot>/etc` exists
owned root and `<jbroot>/etc/lhook.deny` already lives there; no
`/private/var/mobile/.liter8-jetsam-request` exists.

**[LOG/HW] `pfwatch.log`** on device (`/private/var/mobile/pfwatch.log`) has zero
`jetsam` lines (no request has ever been made), while `pfwatch` pid 44 is alive
from current boot. The `l8rebootui` hook log is present in Preferences (see Bug 1)
but `spec=0`, so no row can generate a request.

### Root cause
No wiring defect found in the current code. The end-to-end path is blocked only
by the missing Settings UI row (Bug 1) and, for the operator's CLI, by the stale
`<jbroot>/usr/bin/lhookctl` (Bug 2). The absent `<jbroot>/etc/lhook.jetsam` is the
expected default state, not a failure.

### Unverified/remaining risk
- On `24B156`, `l8_rebootui_init` emitted the install log rather than
  `request parent directory is not writable`, so `access("/private/var/mobile",
  W_OK|X_OK) == 0` passed in Preferences. Whether `mkstemp`/`rename`/`fchmod`
  under Preferences' Seatbelt profile actually succeeds on `.liter8-jetsam-request`
  is **unverified** because the row cannot be tapped yet. The same applies to the
  existing `.liter8-reboot-request` path.
- `l8_jbroot_from_dso` resolves `<jbroot>` from the loaded `l8rebootui.dylib`
  path. The RootHide path is `/private/var/containers/Bundle/Application/.jbroot-…/usr/lib/TweakInject/l8rebootui.dylib`
  (matching markers), but the actual `dli_fname` format in this injection was not
  independently printed; if it were relative, the row title would show
  `Jetsam Multiplier (Unavailable)` instead of `Off` (secondary).
- `lhook` applies the multiplier to new children spawned after launchd reads the
  config (cache keyed by stat fields); existing processes are not retroactively
  rescaled. That is the documented design.

### Proposed fix
After Bug 1's SettingsExperience backend lands, no change is needed in
`pfwatch_jetsam.h`/`lhook_jetsam.h`. Keep the current modes/owners and request
parsing. Add a negative host test if any backend change touches
`l8_write_jetsam_request`; the existing tests cover the request/parse/write
contracts.

### Smallest discriminating on-device test
Once the row is visible:
1. Tap Settings > General > Jetsam Multiplier and select `2x`.
2. Immediately verify over SSH (read-only):
   - `lstat /private/var/mobile/.liter8-jetsam-request` — mode 0600, owner
     mobile, exact bytes `2\n` before `pfwatch` consumes it (may be unlinked
     within the 2s poll window);
   - `pfwatch.log` contains `[pfwatch] jetsam: applied multiplier 2`;
   - `<jbroot>/etc/lhook.jetsam` is root:wheel 0644 with `2\n`;
   - `lhookctl jetsam status` prints `jetsam: multiplier=2 (file:…/etc/lhook.jetsam)`.
3. Spawn a new injected process (for example open an app or let launchd spawn a
   service) and verify its memory limit through `memorystatus_control` is scaled
   by 2 relative to baseline; then reset to `1x` and verify
   `lhookctl jetsam status` returns default and `pfwatch.log` records
   `applied multiplier 1` (lhook treats 1 as no-op).
Before the UI fix, the same watcher path can be tested with a manually created
root-side request, but that is outside the requested no-write scope.

---

## Notes on method and limits
- No device writes, no daemon/app restarts, no DSDI/Xcode/debugger attach.
- The live `Preferences` process (pid 4073) was already running before this
  slice; only its `/proc`-equivalent `ps eww` and `launchctl procinfo` metadata
  were read.
- Archived logs were read by copying device trace files + matching UUIDText
  dictionaries to the host and using the host's `/usr/bin/log show --archive`.
  Log entries whose format UUIDText was not copied show `<compose failure>`;
  the `l8rebootui`/`lhook` entries quoted above resolved because their UUIDText
  files were copied.
- No private device identifiers or secrets are included.

---

## Round 12 implementation

### Seam chosen and 24B156 binary evidence **[STATIC]**

Inspection of the `24B156` dyld shared cache (`/tmp/l8dsc/24B156__iPhone12,3_5/dyld_shared_cache_arm64e`) and mounted rootfs (`/tmp/r12logs/os24`) ruled out three alternatives and identified a pure-ObjC, PPL-safe seam:

1. **No third-party Settings > General extension point:** `/Library/PreferenceLoader` does not exist on the device or `24B156` rootfs, and `Preferences.app` loads Settings > General strictly as the closed `SettingsExperience` plugin `GeneralSettingsUI.GeneralSettings` (`Info.plist` `SettingsExperienceAttributes.FullyQualifiedSettingsExperienceName`), which produces `Settings.SettingsPane<GeneralSettingsUI.GeneralSettingsList>`.
2. **Swift `GeneralSettingsList` provider layer is unsuitable without Swift ABI / inline hooks:** `GeneralSettingsUI.tbd` exports zero `GeneralSettingsList*` Swift symbols, `GeneralSettingsListItemIdentifier` (37 cases) and `GeneralSettingsListSectionIdentifier` (14 cases) are closed internal Swift enums whose handlers are stripped, and A12 `22H390` PPL without `kernel-codesign-invalid` forbids inline code hooks (`MSHookFunction`).
3. **Intercepting `UICollectionViewDataSource` is unsafe for SwiftUI `List`:** `SwiftUI.framework` drives `List` via `SwiftUI.UICollectionViewListCoordinatorBase` (`ShadowListDataSource`) and `UICollectionViewCompositionalLayout`; inflating section/item counts without mirroring SwiftUI's internal diff state risks out-of-bounds traps during `performBatchUpdates` or layout `sectionProvider` callbacks.
4. **Chosen seam: pure-ObjC swizzle on `_TtC7SwiftUI30UpdateCoalescingCollectionView` (`SwiftUI.framework`)**:
   - `GeneralSettingsUI.GeneralSettingsList.body` renders a `SwiftUI.List` backed by `_TtC7SwiftUI30UpdateCoalescingCollectionView : UICollectionView : UIScrollView` (`SwiftUI.framework` DSC), exposing direct `@objc` methods `- (void)layoutSubviews` (`v@:`) and `- (void)didMoveToWindow` (`v@:`) without touching `UIScrollView.contentInset`.
   - `GeneralSettingsList.body` applies `Settings.View.settingsFeatureDescriptionNavigationTitle(_:)` (`Settings.framework`), which invokes `SwiftUI.View.navigationTitle(_:)` with `LocalizedStringResource("General", bundle: GeneralSettingsUI)` (present across all 56 locales in `GeneralSettingsUI.framework/Localizable.loctable`).
   - `SettingsHostUI.SettingsListItem.body` attaches `.accessibilityIdentifier(model.id.automationIdentifier)` with prefix `com.apple.settings.general.` (verified unique to `GeneralSettingsUI` across the entire `24B156` DSC; `Preferences.app` sidebar uses `com.apple.settings.sidebar.collectionView` and `com.apple.settings.general` without a trailing dot, and search uses `com.apple.settings.applicationSearch.collectionView`).
   - Instead of altering SwiftUI's data source, `l8rebootui.m` appends an inset-grouped `UIView` card (`L8_USERSPACE_REBOOT_GROUP`) below `contentSize.height` containing two `UIButton` rows (`L8_JETSAM_MULTIPLIER` and `L8_USERSPACE_REBOOT`), matches cell horizontal margins and corner radius when visible cells exist, and idempotently reconciles `contentInset.bottom` via an associated `L8SwiftUICardTarget` (`appliedBottomInset`) so repeated layouts never compound insets.
   - Tapping either button walks `nextResponder` to the hosting `UIViewController` and calls the existing `l8_present_jetsam_alert` / `l8_present_reboot_alert` and atomic `0600` request-file writers unchanged (`L8SwiftUICardTarget` implements `-setName:` so `l8_jetsam_apply_selection` updates the button title directly).

### Runtime backend selection and fail-closed diagnostics

- `l8_method_matches_any` now logs an explicit `os_log_error` naming class and selector whenever `method == NULL`, argument count mismatches, or type encoding mismatches.
- `l8_rebootui_install_if_ready()` checks `PSGGeneralController` at runtime:
  - When any legacy `PSListController` selector (`specifiers`, `tableView:didSelectRowAtIndexPath:`, `performButtonActionForSpecifier:`) exists, it runs the legacy UIKit backend (`backend=legacy`).
  - When `PSGGeneralController` exists with none of those three selectors (`24B156`), it logs the missing legacy selectors via `os_log_error` and selects the SwiftUI backend (`_TtC7SwiftUI30UpdateCoalescingCollectionView`).
  - The SwiftUI backend preflights both `layoutSubviews` (`v@:`) and `didMoveToWindow` (`v@:`) all-or-nothing before calling `method_setImplementation`; if the class or either selector is absent or mismatched, zero hooks are installed (`backend=none`) and `gL8HooksInstalled` stays `false`.
  - After latching the SwiftUI hooks on lazy `GeneralSettingsUI` load, a one-shot main-queue pass scans existing `UIApplication` scene windows to attach to an already-mounted General collection view.
  - `l8_is_preferences_process()`, `l8_parent_dir_writable()`, single `objc_addLoadImageFunc` registration (`856af4c`), Foundation-only linkage, zero `__interpose`, and zero entitlements are preserved.

### Verification status

- **Verified statically and in host/SDK tests:**
  - `bash device/rebootui/build.sh` builds fat `arm64 + arm64e` `device/rebootui/l8rebootui.dylib` (ad-hoc signed, `com.liter8.l8rebootui`, zero entitlements, links only `Foundation`/`CoreFoundation`/`libobjc`/`libSystem`).
  - `bash device/rebootui/build.sh --host-test-only` runs all 56 host self-tests covering legacy `PSGGeneralController`, sparse controller missing-selector error logs, fail-closed missing/mismatched SwiftUI class/selectors (`backend=none`), SwiftUI backend selection, non-General collection view rejection (sidebar, search, other panes, `com.apple.settings.wifi`, small sheets), card metric matching, layout/inset idempotency, cold-open window scan, Jetsam `4x` write + title update + unwritable error path, Userspace Reboot confirm `1\n` write, and non-Preferences runtime guard.
  - `python3 Tests/l8rebootui-tests.py` (6 tests, including iPhoneOS SDK rootless and RootHide builds) and `python3 Tests/pfwatch-reboot-watch-tests.py` (28 tests) pass.
- **Unverified on hardware (awaiting deploy and operator check):**
  - Actual `Preferences.app` rendering, scrolling, tap responsiveness, dark/light styling, and `navigationItem.title` matching on live `24B156` hardware.
  - End-to-end Seatbelt write permission from `Preferences` to `/private/var/mobile/.liter8-jetsam-request` and `/private/var/mobile/.liter8-reboot-request` through `pfwatch` into `<jbroot>/etc/lhook.jetsam` and `l8reboot`.

### Expected `os_log` lines when Settings > General opens on `24B156`

Stream with `l8oslog --debug -p Preferences` while opening Settings > General:

```text
l8rebootui: PSGGeneralController lacks legacy selectors (specifiers, tableView:didSelectRowAtIndexPath:, performButtonActionForSpecifier:); selecting swiftui-collectionview backend
l8rebootui: backend=swiftui-collectionview class=_TtC7SwiftUI30UpdateCoalescingCollectionView layout=1 window=1
l8rebootui: attached Liter8 rows to GeneralSettings collectionView (sections=<N> match=nav-title)
```

(`match=cell-id` may appear instead of `match=nav-title` when accessibility identifiers are exposed on visible cells.) If any SwiftUI seam check fails on another OS build, `Preferences` remains unhooked and logs `l8rebootui: backend=none _TtC7SwiftUI30UpdateCoalescingCollectionView ...; hooks not installed`.
