# Device provisioning resources

This directory contains the reviewed bootstrap, jailbreak provisioning and
shell-setup inputs migrated from the public iPhone 11 beta-4 work directory.
They are installed as immutable Liter8 resources. The CLI copies them into
`<work-dir>/device-runtime/workflow` before running them, because the
payload builders need a persistent writable `payload/` and build directory.

The checked-in archives are pinned by complete SHA-256 values in
`scripts/device_provision.py`. The launchd input is also pinned to the firmware
profile selected from `BuildManifest.plist`; provisioning refuses an unknown
profile instead of applying a boot-critical patch by pattern alone.

Commands have deliberately narrow device states:

- `liter8 fw bootstrap` runs from the Mac while the phone is in SSHRD and
  installs the Procursus tree on the Data volume.
- `liter8 fw provision --rootfs <mounted-rootfs>` builds the reviewed payloads,
  installs Dropbear and performs the System/Data/Preboot provisioning pass. It
  also patches and entitlement-preserving re-signs `coreauthd`,
  `mobileactivationd`, `ctkd`, `lockdownd`, `remotepairingdeviced` and Setup,
  then installs the five fail-fast ScreenTime overrides recorded by the beta-4
  device research.
  `lockdownd` weak-loads `/usr/lib/l8pair.dylib`, a marker-gated fallback for
  its one pairing identity when the no-content-protection profile cannot
  persist the corresponding system-keychain row. The Dropbear
  payload also supplies the minimal System `/bin/sh`, `ls` and `cat`; the shell
  is required by both root logins and the `com.jbboot` launchd-cache job. The
  same payload installs `/usr/libexec/sftp-server`, the path Dropbear has
  compiled in for the `sftp` subsystem, which is what makes `sftp` and `scp`
  work against a normally-booted device rather than only `ssh`. It
  requires `fw bootstrap` to have created `/var/jb` first. Provisioning also
  installs `/usr/local/bin/l8boot` (`boothelper/`), which that job runs every
  boot: it links Dropbear's `/tmp/bin` and `/tmp/usr/bin` PATH entries into
  `/var/jb`, and enables injection after SpringBoard is up when
  `/var/jb/.lhook_autoenable` exists, which `fw finalize` creates. It also
  installs `/usr/local/bin/l8reboot` (`reboot/`), a universal ad-hoc-signed
  System helper (entitled with `com.apple.private.xpc.launchd.userspace-reboot`
  and `platform-application`) verified by host SHA-256 readback and
  `codesign -v`, and stores its pinned SHA-256 at
  `/private/var/root/.liter8/l8reboot.sha256` (`0600` under `0700`
  `/private/var/root/.liter8`); `fw provision --check` verifies both the
  binary and the pin.
- `liter8 fw setup-shell` runs only after a normal boot and installs the root
  shell profiles on the writable Data volume.
- `liter8 fw finalize` runs once after the first normal boot. It explicitly
  invokes the bootstrap through `/var/jb/bin/sh`, configures passwd databases
  and shells, installs the root profile, installs the dpkg hook that re-signs
  TweakInject dylibs ad-hoc (`tweaksign/`), performs the guarded one-time System
  application registration, restarts SpringBoard and verifies `com.jbboot`.
  It refuses registration when container applications already exist. It also
  installs the rootless POSIX wrapper `/var/jb/usr/bin/l8reboot`
  (`reboot/l8reboot-wrapper.sh`) with SHA-256 readback and `0755`
  root-ownership verification, re-checked by `fw finalize --check`.
- `liter8 fw userspace-reboot [--check]` runs only over normal-boot SSH
  (refusing SSHRD). Profile selection is device-agnostic through
  `FirmwareWorkflowRunner`: it validates the prepared `BuildManifest.plist`
  against `DeviceWorkflowRegistry` and accepts `--work-dir` plus
  `--board <device-class>` and `--experimental` when required (for example,
  `--board d331pap` on reviewed A12 / iOS 18.7.12 `22H390` iPhone XS Max, or
  `--board d331ap --experimental` for experimental `iPhone11,4`). It verifies `/usr/local/bin/l8reboot` against
  `/private/var/root/.liter8/l8reboot.sha256`, checks `/var/jb/usr/bin/l8reboot`,
  and checks `l8reboot status` (`JAILBROKEN` via `/PATCHED_ARM64_` in
  `uname.version`). Without `--check`, it triggers `/usr/local/bin/l8reboot`
  (unlinking `/var/jb/.lhook_enabled` before `reboot3(RB2_USERREBOOT)` so
  `lhook` does not fire prematurely while `kern.bootsessionuuid` stays
  unchanged), polls Dropbear SSH (5s interval, 600s timeout), and verifies that
  `l8reboot status` reports `JAILBROKEN`, `com.jbboot` re-ran in
  `/var/mobile/jbboot.log`, and `pfwatch` is running. Userspace reboots keep the
  patched kernel, loaded trustcaches (`RestoreTrustCache` on `n104ap`;
  `StaticTrustCache` on `22H390`), and PPL/TXM state (permissive TXM on A13
  iOS 27; PPL without TXM/SPTM on A12 `T8020`) in memory without the Mac or
  RP2350, whereas a full reboot still requires `fw boot` from pwn DFU. Both the
  userspace-reboot path and ad-hoc System execution on experimental A12
  `22H390` (`d331pap`, PPL without TXM, `--reclaim-metadata` on `/sbin/launchd`)
  are **hardware-unverified** until an operator runs them on a real device (see
  [the userspace reboot runbook](../docs/runs/UNTETHERED_RUNBOOK.md)).

Provisioning also installs the os_log reader as `/var/root/oslog`. A normally
booted device has no `/usr/bin/log`, so this is the only way to read what a
booted Liter8 device is logging:

```sh
liter8/tools/logdev --info --debug
liter8/tools/logdev -p wifid
```

It goes in root's home on the Data volume because that is the only writable
location once the device has booted; the System volume is sealed read-only.
The binary is the pinned `payloads/oslog` resource and carries Apple's private
logging entitlements, which `logd` checks before it opens a stream, so it is
compared byte for byte after the transfer. Its provenance, its iOS 27 message
layout fix and the reason it must not be re-signed with `codesign` are
documented in `payloads/README.md`.

Add `--check` to inspect the corresponding state without installing files.
Device scripts retain `.orig` or `.prev` copies when replacing boot-critical
content. They still require operator-controlled device state and are never run
as part of build or test targets.

The pairing fallback is active only while
`/private/var/root/Library/Lockdown/.liter8-pairing-fallback` exists. It
interposes the three `SecItem` operations only for access group
`lockdown-identities`, label `com.apple.lockdown.pairingkeypair`, and the system
keychain. The exported RSA private key is stored root-only beside the marker as
`liter8_pairing_key.der`. Removing the marker from SSHRD returns the loaded
dylib to complete pass-through behavior.

The same marker also gates one lockdownd-only LocalAuthentication fallback.
After the user explicitly presses Trust, lockdownd evaluates private policy
1028 (`LocationBasedTrustComputer`) to obtain passcode authorization. The
SEP-less profile returns LocalAuthentication `-1000` with ACM status `-3`
before showing the passcode sheet. `l8pair.dylib` first runs the real policy
and converts only that exact failure to success. Successful evaluations, all
other policies, and all other errors pass through unchanged. Consequently,
this profile retains the explicit Trust decision but cannot provide genuine
SEP-backed passcode proof; removing the marker disables this fallback too.

`wifid` weak-loads `/usr/lib/l8wifi.dylib`. Without SEP the system keychain
cannot retain the generic-password record that carries a Wi-Fi network
password, so the device forgets it on the next boot and a password-protected
network has to be typed again. The dylib keeps that one record in a file on
the Data volume instead, at
`/private/var/preferences/SystemConfiguration/com.liter8.wifi-passwords.plist`.

It is active only while the root-owned `/usr/lib/.liter8-wifi-credentials`
marker exists, and only inside `wifid`. It interposes the four `SecItem`
operations for exactly one class of item: service `AirPort`, class
`kSecClassGenericPassword`. Every other service, every other item class, and
every request that does not match pass through to the real implementation, as
does every request made by any process other than `wifid`. A record's
system-keychain selection is part of its identity, so it is kept in the store
key along with the account. An update that names a new account moves the
record to it, and a change onto an account that already holds a record is
refused rather than overwriting that record.

The stored password is not encrypted: the file is protected only by Unix mode
`0600`, the same tradeoff the pairing fallback already makes for the
lockdownd RSA key. Removing the marker from SSHRD returns the loaded dylib to
complete pass-through behavior.

`coreauthd` also weak-loads `/usr/lib/l8coreauth.dylib`. On SEP-less and
stubbed-ACM boots, ACM can return an empty DTO ratchet-state `NSData` without an
error; `LocalAuthenticationCore` otherwise reads past the end of the buffer and
crashes in `LACDTORatchetSEPStateParser` (on iOS 27 `24A446` in
`ratchetStateFromState:` / `watchdogPackFromState:` at `NULL + 0x120`, and on iOS
18 `22H390` in `gracePeriodStateFromState:` / `timerConfigurationFromState:`).
The guard installs idempotently via `dispatch_once` with exact method arity and
non-block object encoding checks, padding only short state blobs to the parser's
331-byte layout. Valid SEP state is passed through unchanged, and the hook is
restricted to `coreauthd`.

`remotepairingdeviced` weak-loads `/usr/lib/l8remotepairing.dylib`. After its
own visible Trust dialog, the 24A446 daemon skips policy 1013 only when
`MKBGetDeviceLockState(NULL)` returns the disabled-keybag state 3. The Liter8
AKS shim reports scalar unlocked state but leaves the larger lock-state buffer
zeroed, so the real API returns 0 and CoreAuth fails before it can display the
passcode sheet. The interposer returns 3 only in `remotepairingdeviced`, with
the root-owned `/usr/lib/.liter8-remotepairing-fallback` marker enabled, a
`NULL` options argument, real state 0, content protection off, and
unlocked-since-boot true. Every other state passes through unchanged; the
payload does not intercept LocalAuthentication. This separate System marker is
used because normal-boot processes can be denied access to lockdownd's
Data-volume marker.

The same daemon uses the system keychain for its self identity and paired-peer
records. On this SEP-less profile, `SecItemAdd` can report success while the
next PairVerify sees no identities or peers. The dylib keeps the real keychain
as the first choice, then mirrors only the `com.apple.RemotePairing` generic-
password items named `Remote Pairing Identity` or `Remote Pairing Paired Peer`
into the daemon's writable `com.apple.remotepairing` preferences domain. Copy,
update, and delete fall back to that bounded store only when the same System
marker and process guard match. Other keychain access is unchanged.

Exact-device validation completed PairSetup after an explicit Trust decision,
then completed PairVerify on a second connection in the same boot without a
new Trust sheet. After manually bootstrapping the already-mounted personalized
DeveloperDiskImage launchd jobs, CoreDevice enumerated processes and captured a
screenshot. The generated launchd cache now includes
`com.liter8.ddi-services`, which keeps the System-volume `ddiwatch` helper alive.
The helper waits for the DDI's `dtdeviceinfod` plist without busy-looping, then
uses the bootstrap's `/var/jb/usr/bin/launchctl` through `/bin/sh` to register
the complete launch-daemon directory. It resets when the image disappears and
handles a later remount. A native watcher is required because 24A446 has no
`/bin/launchctl`, and exact-device testing showed that `StartOnMount` did not
relaunch a generated-cache job when CoreDevice mounted `/System/Developer`.
After provisioning this watcher and performing a clean normal boot, the helper
remained supervised by launchd, detected the later personalized-image mount,
registered `dtdeviceinfod` and `dtappserviced`, and allowed
`devicectl device info processes` to complete without an SSH bootstrap or host
service restart. The normal Xcode/debugserver/LLDB lifecycle remains untested.

`device/acmucfix/` (`l8acmuc`) was research-only and has been removed: no build
step staged it and it was absent from `TWEAK_SET`. The domestic passcode design
rejected it as an approach
([`docs/superpowers/specs/2026-12-17-domestic-passcode-design.md`](../docs/superpowers/specs/2026-12-17-domestic-passcode-design.md))
because the stub was an incomplete ACM wire protocol with handle-aliasing bugs,
and its global `com.apple.Foundation` injection filter would reach `akd`,
`accountsd` and `ctkd`. The shipped `l8localauth.dylib` supersedes it by
covering the ObjC `LocalAuthentication` facade scoped to four processes.

### RootHide `/var` path views

In a RootHide SSH shell, `/var/...` can resolve through the AppGroup mirror
(`/private/var/mobile/Containers/Shared/AppGroup/.jbroot-<HEX>/var`) instead of
the real Data volume, and a partial mirror only shows part of the tree. Files
written through it report success (`cp`, `mkdir`) but later lookups do not see
them. Verify a path with both views before trusting a write or reporting a
file missing:

- real view: `/bin/ls`, `/bin/cat`, `/private/var/...`, `/rootfs/private/var/...`
- translated view: `<jbroot>/usr/bin/ls` and other GNU tools. In
  `docs/research/ROUND9_R8_FINDINGS.md` §3,
  `/bin/ls /private/var/keybags/usersession.kb` works while
  `<jbroot>/usr/bin/head` on the same path returns `ENOENT`.

This is what made `oslog` look broken: the binary was fine, but it was placed
at a `/var/...` path the mirror shadowed for root.

### Opt-in live-SEP and iCloud tweaks (`--with-sep`)

The `tweaks` payload set also builds and stages four marker-gated `TweakInject`
shims (all disarmed by default on provision via `set_aside_tweak_markers`):

- `l8ctkd.dylib` + `l8sepbag` (`sepctkd/`, gated by `/private/var/jb/.liter8-sep-ctkd`,
  scoped to stock `ctkd`): loads and unlocks a persistent SEPOS keybag at
  `/private/var/jb/etc/l8sepbag.kb` (created/verified by `l8sepbag`) so stock `ctkd`
  serves native hardware SEPOS `SecKey*` operations and real SIK attestation when
  keybag slot `0` is unloaded on `--with-sep` boots.
- `l8act.dylib` (`realactfix/`, gated by `/private/var/jb/.liter8-real-activate`,
  scoped to `mobileactivationd`): overrides `-[DeviceType should_hactivate]` to `NO`
  so `mobileactivationd` can complete genuine `albert.apple.com` activation over
  live hardware SEP, producing a real `activation_record.plist`, FairPlay
  `IC-Info.sisv`, and APNs `DeviceCertificate`.
- `l8icloud.dylib` (`icloudfix/`, gated by `/var/jb/.liter8-icloud` or
  `/usr/lib/.liter8-icloud`, scoped to `akd` and `accountsd`): downgrades
  passcode-bound (`akpu` / `kSecAttrAccessControl` / `requiresTouchID`) GrandSlam
  token writes to `cku` via both `DYLD_INTERPOSE` and `+[ACDKeychainManager _setItem:...]`.
- `l8cdp.dylib` (`cdpfix/`, gated by the same `.liter8-icloud` marker, scoped to
  `Preferences`, `Setup`, `akd`, and `accountsd`): sets `CDPContext._ignoreLockAssertErrors`
  (including during `encodeWithCoder:` so copied contexts carry the flag over XPC
  into Protobox-confined `cdpd`) and `AASignInFlowController.ignoreLockAssertErrors`
  so `SignInValidateCDP` proceeds without keybag slot `0` lock assertions.

Exact-device validation on `iPhone11,6` (`d331pap`, iOS `18.7.12` / `22H390`) booted
with `--with-sep` verified live SEPOS SIK attestation, real Apple activation
(`IC-Info.sisv` + `AAAbsintheSigner` + live `apsd`), full Settings iCloud sign-in,
Octagon circle join (`CliqueStatusIn = 0`), PCS (`status: on`), and iCloud Keychain
sync. Other boards/builds remain unverified for this path, and setting a hardware
device passcode remains unsupported on unencrypted `/private/var`.

### Opt-in domestic software passcode (`l8localauth.dylib`)

When a software lock-screen and Settings passcode is wanted without hardware
SEP credential storage, `l8localauth.dylib` (`localauthfix/`) provides a
marker-gated domestic software passcode using PPL-safe Objective-C
`method_setImplementation` swizzles (no inline C function hooks):

- **Process scoping and marker gate:** `l8localauth.plist` filters injection
  strictly to `SpringBoard`, `Preferences`, `coreauthd`, and
  `LocalAuthenticationUIService` (never global
  `Foundation`). All hooks remain 100% dormant stock pass-through unless the
  root-owned, non-group/other-writable marker `/private/var/jb/.liter8-localauth`
  exists (`lstat`, `S_ISREG`, `st_uid == 0`, `!(st_mode & (S_IWGRP | S_IWOTH))`).
  When `.liter8-localauth` is armed at boot, `l8boot` restarts `coreauthd` after
  `lhook` enables injection so `coreauthd` reloads with `l8localauth.dylib`.
- **PBKDF2-HMAC-SHA256 verifier store:** Passcode state is persisted at
  `/var/mobile/Library/Preferences/com.liter8.passcode.db` using
  PBKDF2-HMAC-SHA256 (100,000 iterations, 32-byte CSPRNG salt, constant-time
  `timingsafe_bcmp`, escalating failed-attempt backoff, atomic `O_NOFOLLOW`
  writes, and `memset_s` scrubbing with no plaintext passcode stored on disk).
  Hooks drive native Settings (`Preferences`) Turn On / Change / Turn Off flows
  on both iOS 18 (`22H390`) and iOS 27 (`LAPSPasscode*` including `LAAdapter`
  and `CDPAdapter` isolation, `LACDTORatchetManager`, `MCProfileConnection`,
  `DevicePINController`), native Lock Screen unlocking (`SpringBoard` CoverSheet
  via `SBFMobileKeyBag`, `SBFMobileKeyBagState`, `SBFUserAuthenticationController`,
  `SBFDeviceLockOutController`, `SBBacklightController`, and dynamic keypad styles
  via `SBUIPasscodeLockViewFactory`), and `coreauthd` (`LACPasscodeHelper`,
  `LAContext`, and an in-process `LACDTORatchetSEPStateParser` short-state guard
  for already-booted devices).
- **Zero-lockout emergency recovery:** Because `dropbear` is on `lhook`'s
  compiled-in `kHardDeny` list and SSH stays accessible regardless of lock
  state, deleting `/private/var/jb/.liter8-localauth` over SSH
  (`rm /private/var/jb/.liter8-localauth`) immediately disables domestic locking
  in `SpringBoard` on the next auth or lock check (even while locked) and
  restores stock pass-through without requiring the passcode or a reboot.
- **`--with-sep` iCloud / Keychain / Octagon isolation:** Because
  `l8localauth.dylib` never injects into `akd`, `accountsd`, `Setup`, `ctkd`,
  `mobileactivationd`, `cdpd`, `securityd`, `keybagd`, or `Sileo`, intercepts
  `LAPSPasscodePersistenceCDPAdapter` locally in `Preferences`, and keeps System
  Keybag slot `0` unloaded (`sls=3`, `noPin|beenUnlocked`), `--with-sep`
  iCloud sign-in, Octagon/CDP, iCloud Keychain sync, `l8ctkd`, and real Apple
  activation remain isolated and unaffected.
- **Validation and limits:** Hardware-validated on iPhone XS Max (`iPhone11,6` /
  `d331pap`, iOS `18.7.12` / `22H390`, `--with-sep`) across live real-framework
  probes and interactive Settings Turn Passcode On, Lock Screen prompt,
  wrong-PIN rejection, correct-PIN unlock, Settings Change Passcode, and Turn
  Passcode Off with zero crashes and intact `--with-sep` daemons. iPhone 11 /
  iOS 27 and System-volume SSHRD re-provisioning of the updated
  `/usr/lib/l8coreauth.dylib` and `/usr/local/bin/l8boot` remain host-tested
  only. This is a **domestic software lock** enforced by the hooked userspace
  processes (`SpringBoard`, `Preferences`, `coreauthd`,
  `LocalAuthenticationUIService`), not hardware SEP /
  kernel Data Protection: `/private/var` stays unencrypted (no APFS Content
  Protection or effaceable storage), and hardware SEP passcode enrollment and
  hardware Apple Pay remain unsupported.

### Opt-in RootHide mode (`--jb-mode roothide`, device-tested)

Default mode across all device commands remains rootless (`/var/jb`). Passing
`--jb-mode roothide` (supported on `fw bootstrap`, `fw provision`,
`fw hybrid-provision`, `fw finalize`, `fw setup-shell`, `fw setup-debugger`,
and `fw userspace-reboot`) selects a RootHide layout anchored inside a
randomized, XOR-checksummed
`/private/var/containers/Bundle/Application/.jbroot-<16-UPPERCASE-HEX>` directory.
**RootHide mode is device-tested with full feature parity with rootless mode**;
see [docs/ROOTHIDE_MODE.md](../docs/ROOTHIDE_MODE.md) for the full
specification and operator sequence.

Key behavioral differences from rootless mode:

- **Shared discovery (`common/l8_jbroot.h`):** System helpers (`lhook`,
  `lhookctl`, `systemhook_icon`, `sbextissue`, `l8boot`, `l8reboot`, `ddiwatch`,
  `l8sepbag`) call `l8_jbroot_discover()` and fail closed (`EEXIST`) if
  `/var/jb` coexists with `.jbroot-*`, multiple `.jbroot-*` directories exist, or
  `.jbroot-*` is a symlink. All 7 marker-gated `TweakInject` shims resolve their
  `.liter8-*` markers and `etc/l8sepbag.kb` via `dladdr()` (`l8_jbroot_from_dso()`),
  and every bundled `TweakInject` dylib (including `l8rebootui.dylib`) builds
  with `-install_name @rpath/<name>.dylib`.
- **PID 1 blacklist & env self-cleanup (`launchdhook/`):** `lhook` issues
  Seatbelt read/exec grants on `<jbroot>`, enforces `<jbroot>/etc/roothide.blacklist`
  via pure-C XML/`bplist00` `CFBundleIdentifier` / `.app` / path matching
  (`lhook_blacklist.h`), strips injection env vars and tokens on denied or
  blacklisted spawns, and self-unsets `LITER8_SANDBOX_*`, `__LHOOK_ROOT`, and
  its own `DYLD_INSERT_LIBRARIES` entries before `main()`. Manage exclusions on
  device with `lhookctl blacklist <list|add|remove|check> [entry]`.
- **No `/var/jb`, `/Applications/Sileo.app`, or `/tmp/bin` symlinks:** `l8boot`
  skips creating `/tmp/bin` and `/tmp/usr/bin` symlinks (and unlinks stale ones);
  interactive root shells discover `<jbroot>` dynamically in `PATH`, while
  non-interactive commands use `tools/sshdev '<cmd>'` or explicit `<jbroot>`
  `Sileo.app` (and optional host-sanitized `RootHide.app` / `Patcher.app`) are
  installed inside `<jbroot>/Applications/` and held via `apt-mark hold`
  (registered via `uicache -p "$JBROOT/Applications/<App>.app"` alongside
  guarded `uicache -a`). `install_bootstrap.sh` splits `<jbroot>/var` into the
  matching AppGroup secondary container
  `/private/var/mobile/Containers/Shared/AppGroup/.jbroot-<16HEX>/var`.
- **Runtime hooks, `libroot`, & `l8roothide`:** `lhook.c` preloads canonical
  `<jbroot>/usr/lib/roothideinit.dylib` before `TweakLoader.dylib`, mints the
  3rd `com.apple.app-sandbox.read-write` Seatbelt grant for AppGroup `/var`,
  honors `_SafeMode`/`.safe_mode`, redirects `CFFIXED_USER_HOME` for jbroot
  binaries, and parses both `etc/roothide.blacklist` and upstream
  `RootHideConfig.plist` (incl. `whitelistMode`). `device/roothidehooks/`
  provides marker-gated, pure-ObjC PPL-safe `SpringBoard` + `lsd` hiding hooks
  (`.liter8-roothide-hooks`); `device/cfprefshook/` provides a RootHide-only,
  marker-gated `cfprefsd` preference-redirection hook (`.liter8-cfprefsd-hook`,
  automatically dormant on A12 `T8020` PPL without `kernel-codesign-invalid`,
  never installed in rootless mode); `device/libroot/` provides `libroot.dylib`;
  and `device/roothide/` builds `/usr/local/bin/l8roothide` (`status`,
  `varclean`, `rerandomize`), mirrored on the host by `liter8 fw roothide`.
- **`@loader_path/.jbroot` symlinks & signing:** `roothide_fixlinks.py` and the
  on-device `roothide-fixlinks.sh` dpkg post-invoke hook maintain relative
  symlinks and `.jbroot` links without kernel R/W `dyldhook`, and `tweaksign.sh`
  re-signs `usr/lib/ellekit`, `usr/lib/libellekit.dylib`, and
  `Library/PreferenceBundles` (`flags=0x0 -> 0x2`) in addition to `TweakInject`.
- **Debugger & A12 `22H390` hook limit:** `fw setup-debugger --jb-mode roothide`
  installs `debugserver-14` from RootHide APT (the RootHide repository ships the
  LLVM 14 package) and explicitly skips TrollStore Lite. On A12 `22H390` (PPL without `kernel-codesign-invalid`), only ObjC
  hooks (`%hook`, `MSHookMessageEx`, `method_setImplementation`) and
  `__DATA,__interpose` are safe (`MSHookFunction` faults).
- **Emergency SSH recovery:** Root SSH (`dropbear` / `sshd`) remains in
  `lhook`'s `kHardDeny`. Run `lhookctl disable && killall SpringBoard` (or
  `tools/sshdev 'lhookctl disable && killall SpringBoard'`) to stop injection
  without rebooting, or `rm <jbroot>/.liter8-localauth` to disable domestic
  passcode locking immediately without a passcode or reboot.

### Settings "Userspace Reboot" row (`l8rebootui.dylib` + `pfwatch`, hardware-unverified)

When the `tweaks` payload set is built and provisioned, `fw provision` installs
`l8rebootui.dylib` (`device/rebootui/`) and its `TweakInject` filter to
`<jbroot>/usr/lib/TweakInject/l8rebootui.{dylib,plist}` (`/var/jb/...` in
rootless mode, or `.jbroot-...` with `@rpath/l8rebootui.dylib` install name in
RootHide mode, via `TWEAK_SET`), and `com.jbboot` (`device/boot/jbboot.sh`) runs
`exec /usr/local/bin/pfwatch`:

- **`Preferences`-only, PPL-safe UI tweak (`l8rebootui.dylib`):**
  `l8rebootui.plist` filters `Executables` strictly to `Preferences` (never
  `com.apple.Foundation`), and runtime guards additionally require
  `getprogname() == "Preferences"` and `access("/private/var/mobile", W_OK | X_OK) == 0`.
  Built as a fat `arm64 + arm64e` dylib linked only against `Foundation` (no
  `UIKit`, `Preferences`, or `GeneralSettingsUI` linkage and no `__DATA,__interpose`),
  it is ad-hoc signed with identifier `com.liter8.l8rebootui` and **zero
  entitlements**. It uses pure Objective-C `method_setImplementation` swizzling
  only (guarded by exact argument-count and type-encoding checks on
  `PSGGeneralController` methods `specifiers`,
  `tableView:didSelectRowAtIndexPath:`, and `performButtonActionForSpecifier:`),
  never modifying signed executable pages.
- **Session-gated visibility:** Because `l8rebootui.dylib` loads through `lhook`
  and `<jbroot>/usr/lib/TweakLoader.dylib`, the **Settings > General > Userspace
  Reboot** row appears **only while `lhook` injection is enabled** for the
  current boot session — via `lhookctl enable` or automatically after
  SpringBoard settles when `<jbroot>/.lhook_autoenable` exists (created by
  `fw finalize`; see
  [`device/launchdhook/SESSION_GUARD.md`](launchdhook/SESSION_GUARD.md)).
  Tapping the row presents a `UIAlertController` confirmation; canceling does
  nothing, and confirming atomically writes `"1\n"` (`mkstemp`, `fchmod(0600)`,
  `fsync`, `rename`) to `/private/var/mobile/.liter8-reboot-request`.
- **`pfwatch` 2-second reboot-watch duty (`device/photoforce/pfwatch.m`, `pfwatch_reboot.h`):**
  Alongside repairing `PosterBoard`, `pfwatch` polls
  `/private/var/mobile/.liter8-reboot-request` every 2 seconds while preserving
  `com.jbboot`'s launchd supervision and `PosterBoard` repair (`ensure_repaired`).
  When a request appears, `pfwatch` opens it with `O_RDONLY | O_NOFOLLOW`,
  validates via `fstat` that it is a single-link regular file (`S_ISREG`,
  `st_nlink == 1`), not group/world-writable, and owned by `root` (`uid 0`) or
  `mobile` (`uid 501`), and **unlinks the request file before acting** so a
  persisted file cannot cause an infinite reboot loop. It then reads the pinned
  `0600` root-owned SHA-256 digest from `/private/var/root/.liter8/l8reboot.sha256`,
  opens `/usr/local/bin/l8reboot` with `O_RDONLY | O_NOFOLLOW` (`uid 0`, mode
  `0755`), verifies its SHA-256 over the open descriptor with `timingsafe_bcmp`,
  and `fork`/`execve`s `/usr/local/bin/l8reboot` directly (sanitized
  environment, no shell and no `PATH` lookup), reaping the child via `waitpid`.
- **Hardware-unverified status:** Neither `l8rebootui.dylib`, `pfwatch`'s
  reboot-watch duty, nor `/usr/local/bin/l8reboot` has been executed on real
  hardware (host self-tests, source/plist invariants, and iPhoneOS SDK
  build/signature checks only). Whether `Preferences` Seatbelt on `22H390`
  permits `access("/private/var/mobile", W_OK | X_OK)` and atomic writes to
  `/private/var/mobile/.liter8-reboot-request` is also unverified on device; see
  [the userspace reboot runbook](../docs/runs/UNTETHERED_RUNBOOK.md).

### Hybrid iOS 27 shim (`hybrid27fix/l8hybrid27.dylib`)

`device/hybrid27fix/` builds `l8hybrid27.dylib`, an opt-in, marker-gated
compatibility interposer for the iOS 27.2.1 (`24B156`) userland on the
`22H390` kernel. The A12 `T8020` boots under PPL, so the dylib is pure C,
links only `IOKit.framework` and `libSystem.B.dylib`, and uses
`__DATA,__interpose` rather than inline executable-page patches. It is built
with the iPhoneOS SDK or reused as a signed prebuilt by
`device/fetch_payloads.sh`; `device/sshrd_hybrid_transplant.sh` installs it as
`/mnt1/usr/lib/l8hybrid27.dylib`.

The shim activates only when `/private/var/jb/.liter8-hybrid27` is a
root-owned, non-group/world-writable regular file. When the marker is absent,
unreadable or untrusted, every interposed call forwards to the stock
implementation. Its `README.md` documents the interposed functions:
`sysctlbyname` for `hw.jetsam_properties_product_type` and `hw.mempath`,
`IOConnectCallMethod` and `IOConnectCallScalarMethod` for the
`AppleKeyStore` selector 12 input-count fallback, `dlopen` for
`/System/Library/VideoCodecs/ave.videoencoder`, and the
`DYLD_INSERT_LIBRARIES` scrub constructor.

### Hybrid transplant (`sshrd_hybrid_transplant.sh`)

`device/sshrd_hybrid_transplant.sh` is the SSHRD-side helper called by
`fw hybrid-provision` through `scripts/device_hybrid_provision.py`. It refuses
a normal-boot install, resolves the System, Data and Preboot volumes at run
time, refuses any `cryptex1` canary, and verifies every staged file by
SHA-256 on readback. `--check` performs a read-only inspection, `--rollback`
disarms the hybrid27 markers and restores donor backups, and `--sync-cryptex`
forces Preboot Cryptex sync. The script itself performs no host-side
resolution; the bundle and records come from Swift and
`scripts/hybrid_rootfs.py`.
