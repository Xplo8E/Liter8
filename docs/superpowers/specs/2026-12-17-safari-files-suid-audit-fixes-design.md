# Safari Downloads, Files App, Setuid Mount, and Device Shim Audit Fixes

- **Date:** 2026-12-17
- **Base Commit:** `442678b` (branch `t3/c8dd04a2`)
- **Targets:** iPhone XS Max (`iPhone11,6` / `d331pap`, iOS 18.7.12 `22H390`, `--with-sep`) and iPhone 11 (`iPhone12,1` / `n104ap`, iOS 27), both rootless (`/var/jb`) and RootHide (`.jbroot-<16HEX>`).
- **Hardware Telemetry Status:** Live SSH (`./tools/sshdev true`) was initially unreachable during Phase 1 research, then became reachable during Phase 3 verification (`iPhone11,6` / `22H390`, rootless `/var/jb`). Live read-only checks and Data-volume-only (`/var/jb/...`) deployment results are recorded in Section 3.

## 1. Root Causes and Design Decisions

### 1.1 Bugs 1 and 2: Safari Downloads Not Showing and Files App Broken / Tab-Switch Crash

- **Root cause:** `DeviceTreePatcher.swift` sets `/chosen/ephemeral-storage=1`, causing `keybagd` and `usermanagerd` to skip Personal persona (`UMUserPersonaType = 0`) initialization. `/private/var/keybags/persona.kb` contains only System (`99`) and Default (`199`). `l8persona` (`device/personafix/`) intercepts only `MIUserManagement` inside `installd`, `installcoordinationd`, and `appstored`.
  - In `FileProviderDaemon`, `+[FPDProviderDescriptor personaFromExtensionRecord:managedPersona:]` and `-[FPDXPCServicer addDomain:...]` resolve `[UMUserPersonaAttributes personaAttributesForPersonaType:0]` (`nil`) and reject domain registration against `currentPersona`.
  - In `LocalStorageFileProvider.appex` (`libfssync/InternalPathsManager.swift`), `+[NSURL(FPAdditions) fp_personaSharedDirectory]` returns `nil`, triggering a fatal Swift trap (`brk #0x1`: `"Unable to retrieve home URL for current persona"`).
  - Safari (`_SFDownload` -> `DOCDownloadImportManager` -> `Downloads.xpc` -> `DOCDownloadSettings`) finds zero suitable FileProvider domains, deletes its placeholder, and skips final import.
  - `Files.app` (`18.1`) and `DocumentManagerExecutables.framework` (`24A434`) render Tags from `DOCTagRegistry` (`NSUserDefaults`), stall `DOCSourceObserver` (`hasReceivedFirstFullUpdate == 0`, leaving Recents blank), and trap in `DOCBrowserNavigationDataSource` (`"We cannot create a new browser dataSource without a source"`, `brk #0x1`) on tab switch.
- **Approach chosen (Option C: standalone `device/filesfix/l8files.dylib`):**
  - Keep `l8persona.dylib` untouched to preserve blast-radius isolation for App Store installs, TrollStore, and Remove App.
  - Add a separate, strictly scoped TweakInject shim `device/filesfix/` (`l8files.m`, `l8files.plist`, `build.sh`, `test_l8files.m`), PPL/TXM-safe (`method_setImplementation` only, zero `MSHookFunction`, zero hardcoded offsets).
  - **Process scope (`l8files.plist` + runtime `getprogname()` allowlist):** `fileproviderd`, `LocalStorageFileProvider`, `Files`, `Downloads`, `MobileSafari`.
  - **Fail-closed marker guard:** `lstat` + `S_ISREG` + `st_uid == 0` (relaxed to `geteuid()` only under `#ifdef LITER8_FILES_TEST`) + `(st_mode & 0022) == 0` on `<jbroot>/.liter8-files` resolved via `l8_jbroot_from_dso()`.
  - **Stock pass-through guard:** Call genuine `+[UMUserPersonaAttributes personaAttributesForPersonaType:0]` first. If it returns non-nil with a non-empty `userPersonaUniqueString`, do zero swizzling.
  - **ObjC hooks (all validated for arity and return/argument type encodings before `method_setImplementation`):**
    1. `+[UMUserPersonaAttributes personaAttributesForPersonaType:]` and `+[UMUserPersonaAttributes personaAttributesForPersonaType:withError:]`: when `type == 0` and original returns `nil`, return a synthesized `UMUserPersonaAttributes` whose `userPersonaUniqueString` matches `[[[UMUserManager sharedManager] currentPersona] userPersonaUniqueString]` (falling back to `"FEEDEEEE-DDDD-CCCC-BBBB-550000000000"` if nil), `userPersonaType = 0`, `isPersonalPersona = YES`, `personaLayoutPathURL = [NSURL fileURLWithPath:@"/private/var/mobile" isDirectory:YES]`. Pass through all `type != 0` and non-nil originals.
    2. `-[UMUserPersona isPersonalPersona]`: when original returns `NO`, device lacks genuine `type 0`, and persona is not enterprise/managed/guest/system, return `YES`.
    3. `+[NSURL fp_personaSharedDirectory]` and `+[NSURL fp_homeDirectory]`: call original IMP first; if non-nil, return untouched. If `nil`, `geteuid() != 0`, and current persona is not enterprise/data-separated, return `[NSURL fileURLWithPath:@"/private/var/mobile" isDirectory:YES]`.
  - **Lifecycle wiring:** Stage via `device/fetch_payloads.sh` and `device/sshrd_provision.sh`; arm `<jbroot>/.liter8-files` and restart `fileproviderd` in `device/finalize.sh` and `device/boothelper/l8boot.c` (when `.liter8-files` is armed).
  - **Alternatives rejected:** Dropping `/chosen/ephemeral-storage=1` globally breaks SEP-less and `--with-sep` keybag assumptions; modifying `usermanagerd`/`keybagd` without live hardware telemetry risks regressing AKS/Keychain/`l8localauth`.

### 1.2 Bugs 3 and 4: `sudo` `nosuid` Error and `su: not running setuid`

- **Root cause:** Liter8 places both rootless (`/private/var/jb`) and RootHide (`.jbroot-<16HEX>`) on `/private/var`, which iOS mounts with `MNT_NOSUID` and `MNT_NODEV`. `device/bootstrap_1900.tar.zst` already ships all 8 setuid binaries (`sudo`, `su`, `passwd`, `login`, `chpass`, `newgrp`, `quota`, `shshd`) at `04755 root:wheel`, `flags=0x2(adhoc)`. `KernelSandboxResolver.swift` already stubs `mount_check_remount -> 0`, yet neither `l8boot.c`, `jbboot.sh`, nor `finalize.sh` remounts `/private/var` without `nosuid`.
- **Critical Darwin `mount` detail:** `/sbin/mount -u -o suid` drops `nodev` and `noatime` when forwarding to `mount_apfs`, and `mount_apfs` rejects omitting `protect` on a `MNT_CPROTECT` volume.
- **Fix design:**
  1. **`device/boothelper/l8boot.c`:** Add `ensure_var_suid()` executed synchronously before `fork()` on every boot (and callable via `l8boot suid`). It inspects `statfs("/private/var", &sfs)`, no-ops if `!(f_flags & MNT_NOSUID)`, builds `-o suid` plus preserved flags (`nodev`, `noatime`, `nobrowse`, `protect`, `noexec`, `ro`) from `sfs.f_flags`, spawns `/sbin/mount -u -o <opts> /private/var` via `posix_spawn` + `waitpid` (non-fatal on error so boot/Dropbear never blocks), and re-checks `statfs` to log old/new flags.
  2. **`device/launchdhook/lhook.c`:** Exclude setuid/setgid executables (`kSetuidDeny` names plus `stat(path, &st) == 0 && (st.st_mode & (S_ISUID | S_ISGID))`) in `spawn_common()` so `lhook` actively strips `DYLD_INSERT_LIBRARIES`, `__LHOOK_ROOT`, and `LITER8_SANDBOX_*_TOKEN` from setuid spawns; add `if (issetugid()) return 0;` after `scrub_child_env()` in `liter8_load_tweaks()`.
  3. **`device/install_bootstrap.sh`, `device/tweaksign/tweaksign.sh`, `device/finalize.sh`:** Verify `04755 root:wheel` on all 8 bootstrap setuid binaries (not just `sudo`) + `giveMeRoot` + `sudoers` permissions; add defensive setuid mode preservation in `tweaksign.sh`; invoke `l8boot suid` / check `/private/var` mount flags in `finalize.sh`.

### 1.3 Bug 5: First Launch of Newly Installed App Store Apps Fails; Second Launch Works

- **Status:** Exact runtime causality is **UNVERIFIED without live CrashReporter `.ips` and `oslog` telemetry**. We do NOT add speculative hooks into `containermanagerd`, `runningboardd`, or `lsd`.
- **Defensive hygiene fix applied:** Add `fairplayd` and `fairplayd.H2` to `device/launchdhook/lhook.deny` and `kDefaultDeny` in `device/launchdhook/lhook.c`. No tweak targets FairPlay DRM daemons, and injecting `TweakLoader.dylib` into `fairplayd.H2`'s strict DRM sandbox is an unguarded hazard during cold FairPlay bringup on newly installed encrypted App Store binaries.

### 1.4 Proactive Codebase Audit Fixes

1. **`device/localauthfix/l8_acm.m` (HIGH):** Move default `l8acm.master` path from `/var/mobile/Library/l8acm.master` (which hits `EPERM` under `coreauthd`'s `temporary-sandbox`) into `<jbroot>/var/mobile/Library/l8acm.master` via `l8_jbroot_from_dso()` + `l8_jbroot_join()`, with one-time migration from the legacy path when running outside `coreauthd` (matching `l8_passcode_store.c`).
2. **`device/keychainprobe/l8keychain.m` (HIGH):** Make `mac_key()` return `bool` and propagate `load_master_locked()` failure instead of computing HMACs over zeroed `gMaster`. Gate both `L8KC` and RFC-3394 unwrap paths on master availability before MAC verification or `kAKSStatusNotPermitted -> kAKSStatusDrop` translation so recoverable master faults never delete valid keychain items. Make master key creation atomic (`temp + fsync + rename`, `unlink` on error).
3. **`device/boothelper/l8boot.c` & `device/finalize.sh` (MEDIUM-HIGH):** Restart `iconservicesagent` when publishing `.lhook_enabled` / finalizing so `systemhook.dylib` loads into `iconservicesagent` even when it spawned during the 20s pre-enable settle window.
4. **`device/trustdfix/l8trustd.m` & `device/icloudfix/l8icloud.m` (MEDIUM):** Enforce `lstat` + `S_ISREG` + `#ifdef LITER8_TRUSTD_TEST` / `#ifdef LITER8_ICLOUD_TEST` gating for `st_uid == geteuid()`. Add ObjC return and argument type-encoding validation to `l8icloud_install_acd_swizzle()`.
5. **`device/ddiwatch/ddiwatch.c` & `device/photoforce/pfwatch.m` (MEDIUM):** Open `/private/var/tmp/liter8-*.lock` with `O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC` and validate `fstat()` (`S_ISREG` and `st_uid == 0` in non-test builds) before `flock()`.
6. **Test Suite Fixes (LOW):** Update stale literal `payload/l8keychain.dylib` / `payload/l8trustd.dylib` assertions in `Tests/python-workflow-tests.py:5367-5368` to `"$PAYLOAD_DIR/..."`; resolve `self.mountpoint.resolve()` in `Tests/rootfs-cleanup-tests.py:179` for macOS `/var` -> `/private/var` symlink compatibility.

## 2. Parallel Implementation Partition (Disjoint File Ownership)

- **Impl Worker 1 (`l8files`):** `device/filesfix/*` (new directory: `l8files.m`, `l8files.plist`, `build.sh`, `test_l8files.m`).
- **Impl Worker 2 (`l8boot` + `lhook`):** `device/boothelper/l8boot.c`, `device/launchdhook/lhook.c`, `device/launchdhook/lhook.deny`, `Tests/l8boot-tests.py`, `Tests/lhook-session-tests.py`.
- **Impl Worker 3 (Audit C/ObjC Shims):** `device/localauthfix/l8_acm.m`, `device/localauthfix/build.sh` (and host test if separate), `device/keychainprobe/l8keychain.m`, `Tests/l8keychain-tests.py`, `device/trustdfix/l8trustd.m`, `device/icloudfix/l8icloud.m`, `device/icloudfix/build-host-test.sh` (and host test), `device/ddiwatch/ddiwatch.c`, `device/photoforce/pfwatch.m`.
- **Impl Worker 4 (Provisioning, Finalize, Bootstrap, Test Regressions):** `device/fetch_payloads.sh`, `device/sshrd_provision.sh`, `device/install_bootstrap.sh`, `device/tweaksign/tweaksign.sh`, `device/finalize.sh`, `Tests/python-workflow-tests.py`, `Tests/rootfs-cleanup-tests.py`.

## 3. Verification Plan

- Run `make test`, all native `--host-test-only` / `build-host-test.sh` suites (including new `device/filesfix/build.sh --host-test-only`), and all Python/shell suites (`l8boot-tests.py`, `lhook-session-tests.py`, `lhook-roothide-tests.py`, `l8keychain-tests.py`, `provision-guards-tests.py`, `boot_artifacts_sep_tests.py`, `rootfs-cleanup-tests.py`, `$HOME/.liter8/venv/bin/python3 Tests/python-workflow-tests.py`, `fw-workflow-integration.sh`).
- **Live Hardware Observations (`22H390` rootless `/var/jb`, Data-volume only, zero System edits, no reboot):**
  1. **`Files` crash confirmed:** `Files-2026-12-17-195526.ips` shows `EXC_BREAKPOINT / SIGTRAP` in `libswiftCore.dylib _assertionFailure(_:_:file:line:flags:)` inside `Files`, matching the `DOCBrowserNavigationDataSource` `source == nil` trap. `l8files.dylib`, `l8files.plist`, and `/var/jb/.liter8-files` (`0644 root:wheel`) were staged to `/var/jb/usr/lib/TweakInject/` and `fileproviderd` was restarted (interactive UI verification of Files/Safari Downloads requires unlocking the screen).
  2. **`/private/var` `nosuid` confirmed sticky on `22H390`:** `/var/jb/usr/bin/sudo` and `/var/jb/usr/bin/su` are both `-rwsr-xr-x 1 root wheel` on disk, `/private/var` (and `/private/preboot`) are mounted `nosuid`, and both `/sbin/mount -u -o suid,nodev,noatime /private/var` and `/sbin/mount_apfs -o update,suid,nodev,noatime /dev/disk1s2 /private/var` exit `0` while keeping `nosuid` set. Tier 1 (`l8boot` `ensure_var_suid()`) is safe and non-fatal, and this proves Tier 2 (a semantic `KernelExecSugidResolver` on `exec_check_permissions()` against private kernelcache fixtures, plus DFU boot) is required to allow setuid execution from `/private/var` on `22H390`.
  3. **Bug 5 crash confirmed:** `prod-2026-12-17-195600.ips` (newly installed App Store app) shows `CODESIGNING / Invalid Page` (`EXC_BAD_ACCESS / SIGKILL / KERN_PROTECTION_FAILURE`) on a `mapped file` (`r--/r-- SM=COW`) while `lhook` is loaded. Because `22H390` deliberately omits `kernel-codesign-invalid`, further investigation of why the mapped page fails code-signature validation on launch #1 vs. launch #2 requires live `oslog` capture during an install + first-launch cycle.
  4. **Remaining unverified on hardware:** Interactive UI verification of Files/Safari Downloads under `l8files.dylib`, `coreauthd` `<jbroot>/var/mobile/Library/l8acm.master` read/write under `l8localauth`, and `iconservicesagent` `systemhook.dylib` load after `l8boot` restart.
