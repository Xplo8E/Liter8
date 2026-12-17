# RootHide Mode (`--jb-mode roothide`)

> [!WARNING]
> **Opt-in only and hardware-unverified.** Rootless (`/var/jb`) remains the default jailbreak layout across every `liter8 fw` subcommand. **All on-device RootHide execution — on both A13 / iOS 27 (`n104ap`) and A12 / iOS 18.7.12 (`22H390`, `d331pap`/`d331ap`) — is hardware-unverified** until an operator runs the flow on physical hardware. Current evidence is limited to Swift unit tests, host-compiled C/Objective-C tests, iPhoneOS SDK cross-compile checks, and mocked Python workflow/SSH tests.

RootHide mode places the Procursus bootstrap, ElleKit, tweaks, and Sileo inside a cryptographically randomized, XOR-checksummed directory under `/private/var/containers/Bundle/Application/.jbroot-<16-UPPERCASE-HEX>`, eliminates static `/var/jb`, `/Applications/Sileo.app`, and `/tmp/bin` paths, and adds a pure-C per-app blacklist and injection environment cleanup inside PID 1 `lhook`.

---

## Layout invariants and design boundaries

When `--jb-mode roothide` is used:

- **Randomized jailbreak root:** `/private/var/containers/Bundle/Application/.jbroot-<16-UPPERCASE-HEX>` (exact 24-byte directory name). The 64-bit `jbrand` integer is non-zero and satisfies upstream `libroothide`'s XOR checksum (`(uint8_t)(val & 0xFF) == XOR(bytes 1..7)`). It must be a real root-owned directory (`0755`, `0:0`), never a symlink.
- **No `/var/jb`, `/Applications/Sileo.app`, or `/tmp/bin` symlinks:**
  - `/var/jb` and `/private/var/jb` are absent.
  - `Sileo.app` is installed inside `<jbroot>/Applications/Sileo.app`, never at `/Applications/Sileo.app` on the System volume.
  - `l8boot` does **not** create `/tmp/bin` or `/tmp/usr/bin` symlinks (and unlinks any pre-existing symlinks there) so `/tmp` never discloses `.jbroot-<16HEX>`.
- **Fail-closed mixed-mode guards:** `l8_jbroot_discover()`, `l8boot`, `l8reboot`, `scripts/device_userspace_reboot.py`, and provisioning scripts fail closed (`EEXIST` / non-zero exit) if `/var/jb` (or `/private/var/jb`) coexists with a `.jbroot-*` directory, if more than one `.jbroot-*` directory exists, or if `.jbroot-*` is a symlink.
- **Explicit non-goals in v1:**
  - **No normal-boot kernel R/W `dyldhook`, `jbserver`, `hookd`, or `unsandbox()`:** Liter8 uses physical `.jbroot` symlinks plus `lhook` Seatbelt grants so stock `dyld` resolves `@loader_path/.jbroot/*` without `tfp0` or runtime `dyld` patching.
  - **No runtime C-hook daemon hiding (`roothidehooks`):** Upstream `cfprefsd`/`lsd`/`SpringBoard` hooks using `MSHookFunction` are not included (and cannot run on A12 `22H390` PPL; see [A13 TXM vs A12 `22H390` PPL hooking limits](#a13-txm-vs-a12-22h390-ppl-hooking-limits)).
  - **No dual-container `AppGroup` `/var` relocation:** `<jbroot>/var` remains inside `.jbroot-<16HEX>` so a single pair of `lhook` Seatbelt extensions (`com.apple.app-sandbox.read` and `com.apple.sandbox.executable`) covers the entire jailbreak root.

---

## CLI usage and option scoping (`--jb-mode`)

`JailbreakMode` ([`Sources/Liter8Core/Firmware/JailbreakMode.swift`](../Sources/Liter8Core/Firmware/JailbreakMode.swift)) defines `.rootless` (default) and `.roothide`.

In [`Sources/Liter8CLI/FirmwareCommands.swift`](../Sources/Liter8CLI/FirmwareCommands.swift), `--jb-mode <rootless|roothide>` is accepted **only** on the six device/bootstrap `fw` subcommands:

- `fw bootstrap`
- `fw provision`
- `fw finalize`
- `fw setup-shell`
- `fw setup-debugger`
- `fw userspace-reboot`

All other commands (`fw prepare`, `fw make-cfw`, `fw restore-cfw`, `fw get-rd`, `fw boot-rd`, `fw get-boot`, `fw boot`, `fw verify-cfw`, `fw prepare-rootfs`, `fw unmount-rootfs`, `fw capture-ticket`, and non-`fw` subcommands) reject `--jb-mode` at parse time.

[`Sources/Liter8CLI/FirmwareScriptRunner.swift`](../Sources/Liter8CLI/FirmwareScriptRunner.swift) unconditionally scrubs any inherited `LITER8_JB_MODE` variable from the parent environment before explicitly setting `LITER8_JB_MODE=rootless` or `LITER8_JB_MODE=roothide` for those six actions (and leaving it unset everywhere else).

### Operator sequence (hardware-unverified)

> [!CAUTION]
> `fw restore-cfw` performs an erase restore and wipes all data on the device. For experimental multi-board targets such as iPhone XS Max (`d331pap`, `22H390`), pass `--experimental --board d331pap` to every `fw` invocation.

1. **Prepare, build, restore, and boot SSHRD** (no `--jb-mode` flag on these steps):
   ```sh
   export WORK_DIR="$PWD/.liter8"
   .build/release/liter8 fw prepare --file /path/to/firmware.ipsw
   .build/release/liter8 fw make-cfw
   .build/release/liter8 fw restore-cfw
   .build/release/liter8 fw get-rd
   .build/release/liter8 fw boot-rd
   ```
2. **Bootstrap and provision in RootHide mode (in SSHRD):**
   ```sh
   .build/release/liter8 fw bootstrap --jb-mode roothide --check
   .build/release/liter8 fw bootstrap --jb-mode roothide
   .build/release/liter8 fw prepare-rootfs
   .build/release/liter8 fw provision --jb-mode roothide --check
   .build/release/liter8 fw provision --jb-mode roothide
   .build/release/liter8 fw unmount-rootfs
   ```
   Pass `--with-sep` to `fw provision --jb-mode roothide` (and `fw get-boot` / `fw finalize`) when using live hardware SEPOS.
3. **Normal boot and first-boot finalize:**
   ```sh
   .build/release/liter8 fw get-boot
   .build/release/liter8 fw boot
   # Wait for SSH over USB (iproxy 2222:22) on the booted OS, then:
   .build/release/liter8 fw finalize --jb-mode roothide --check
   .build/release/liter8 fw finalize --jb-mode roothide
   .build/release/liter8 fw finalize --jb-mode roothide --check
   ```
4. **Optional post-finalize helpers:**
   ```sh
   .build/release/liter8 fw setup-shell --jb-mode roothide
   .build/release/liter8 fw setup-debugger --jb-mode roothide
   .build/release/liter8 fw userspace-reboot --jb-mode roothide --check
   .build/release/liter8 fw userspace-reboot --jb-mode roothide
   ```

---

## Architecture

### Shared C runtime discovery (`device/common/l8_jbroot.h`)

A single pure-C99, Foundation-free header ([`device/common/l8_jbroot.h`](../device/common/l8_jbroot.h)) serves both System binaries and sandboxed shims:

- **System helpers (`l8_jbroot_discover`):** Used by PID 1 `lhook`, `lhookctl`, `systemhook_icon`, `sbextissue`, `l8boot`, `l8reboot`, `ddiwatch`, and `l8sepbag`. Checks `/private/var/jb` (`is_roothide = 0`) and `/private/var/containers/Bundle/Application/.jbroot-<16HEX>` (`is_roothide = 1`), validating directory ownership (`uid == 0`), non-symlink status (`lstat` + `S_ISDIR`), and the 64-bit `jbrand` XOR checksum (`l8_jbroot_is_valid_name`), while ignoring 36-character app bundle UUID directories. Fails closed with `EEXIST` if both layouts or multiple `.jbroot-*` directories exist, and `ENOENT` if neither is present.
- **Sandboxed `TweakInject` shims (`l8_jbroot_from_dso`):** Used by `l8ctkd`, `l8act`, `l8icloud`, `l8cdp`, `l8localauth`, `l8persona`, and `l8acmuc` to locate `<jbroot>` (markers and `etc/l8sepbag.kb`) via `dladdr()` on an in-image address, stripping `/usr/lib/TweakInject/` (or `/usr/lib/ellekit/`, `/usr/lib/`) and validating with `l8_jbroot_is_valid_path()`. This performs zero directory scans and reads zero environment variables. When built with `LITER8_JB_MODE=roothide`, each shim's `build.sh` uses `-install_name @rpath/<name>.dylib`.

### PID 1 `lhook`, per-app blacklist, and `lhookctl blacklist`

- **Dynamic root & Seatbelt grants ([`device/launchdhook/lhook.c`](../device/launchdhook/lhook.c)):** PID 1 caches the validated `<jbroot>` once `/private/var` mounts (retrying while `ENOENT`, failing closed on `EEXIST`) and resolves `.lhook_enabled`, `.lhook_debug`, `tmp/lhook.log`, `etc/lhook.deny`, `etc/roothide.blacklist`, and `usr/lib/TweakLoader.dylib` relative to `<jbroot>`. Allowed spawns receive `com.apple.app-sandbox.read` and `com.apple.sandbox.executable` tokens covering `<jbroot>`, plus transient `__LHOOK_ROOT=<jbroot>`.
- **Pure-C app blacklist ([`device/launchdhook/lhook_blacklist.h`](../device/launchdhook/lhook_blacklist.h)):**
  - `lhook_extract_app_bundle()` recognizes container app paths under `/var/containers/Bundle/Application/<36-char-UUID>/<Name>.app/...` (including `.app/PlugIns/<Ext>.appex/...`), rejecting 24-character `.jbroot-<16HEX>` directories.
  - `lhook_read_bundle_id()` reads `<bundle>/Info.plist` with `O_RDONLY | O_NOFOLLOW` (bounded at 256 KB) and extracts `CFBundleIdentifier` in pure C99 from both XML plists and binary `bplist00` plists (ASCII and UTF-16BE), returning `-1` cleanly on malformed or truncated inputs without CoreFoundation/Foundation in PID 1.
  - `lhook_is_blacklisted()` reads `<jbroot>/etc/roothide.blacklist` (must be a root-owned regular file without group/world write bits, `<= 64 KB`, cached by `mtime`, size, and inode) and matches by `CFBundleIdentifier`, `<Name>.app` basename, or exact executable path.
- **Hard deny, stripping, and child env cleanup:**
  - `kHardDeny` (12 boot/SSH/signing/trust daemons, including `launchd`, `amfid`, `trustd`, `securityd`, `dropbear`, and `sshd`) and `<jbroot>/etc/lhook.deny` run before `lhook_is_blacklisted()`.
  - On denied, blacklisted, or non-injecting spawns, `lhook` strips `/usr/lib/lhook` and `/usr/lib/systemhook.dylib` from `DYLD_INSERT_LIBRARIES`, strips `LITER8_SANDBOX_READ_TOKEN`, `LITER8_SANDBOX_EXEC_TOKEN`, `__LHOOK_ROOT`, `_SafeMode`, and `_MSSafeMode`, and issues no sandbox tokens.
  - In allowed children, `liter8_load_tweaks()` saves tokens in-process (for sandboxed re-spawners such as `xpcproxy`) and immediately `unsetenv`s `LITER8_SANDBOX_READ_TOKEN`, `LITER8_SANDBOX_EXEC_TOKEN`, `__LHOOK_ROOT`, and its own `DYLD_INSERT_LIBRARIES` entries before calling `dlopen("<jbroot>/usr/lib/TweakLoader.dylib")` and entering `main()`.
- **Blacklist management ([`device/launchdhook/lhookctl.c`](../device/launchdhook/lhookctl.c)):**
  ```sh
  lhookctl status
  lhookctl enable
  lhookctl disable
  lhookctl blacklist list
  lhookctl blacklist add com.example.app
  lhookctl blacklist add MyBank.app
  lhookctl blacklist check com.example.app
  lhookctl blacklist remove com.example.app
  ```
  `lhookctl blacklist` validates entries against control characters, whitespace, and leading `#`, updates `<jbroot>/etc/roothide.blacklist` atomically (`0644`), and exits `0` from `check` when matched (`1` otherwise).

### `@loader_path/.jbroot` symlinks and `tweaksign`

Without kernel R/W `dyldhook`, stock `dyld` resolves `@loader_path/.jbroot/...` links found inside RootHide packages using real relative `.jbroot` symlinks on disk:

- **Host normalizer ([`device/roothide_fixlinks.py`](../device/roothide_fixlinks.py)):** Converts internal absolute symlinks (such as `usr/lib/TweakLoader.dylib -> /usr/lib/ellekit/libinjector.dylib`) into relative links (rejecting any `..` traversal escaping `<jbroot>`), creates `<jbroot>/.jbroot -> .`, and synthesizes relative `.jbroot` symlinks in runtime directories and every directory containing a Mach-O file (`--check` exits non-zero on any missing `.jbroot` link or unconverted internal symlink).
- **On-device dpkg hooks ([`device/tweaksign/roothide-fixlinks.sh`](../device/tweaksign/roothide-fixlinks.sh) and [`device/tweaksign/tweaksign.sh`](../device/tweaksign/tweaksign.sh)):**
  - `roothide-fixlinks` runs as a `dpkg` post-invoke hook before `tweaksign`, normalizing newly installed `iphoneos-arm64e` packages and creating `.jbroot` links.
  - `tweaksign` derives `JBROOT` from `$0`; in RootHide mode it re-signs `flags=0x0` Mach-O files (`ldid -S -Cadhoc`, `flags=0x2`) across `usr/lib/TweakInject`, `usr/lib/ellekit`, `usr/lib/libellekit.dylib`, and `Library/PreferenceBundles`. This is required because upstream `ellekit_1.2-3` ships `flags=0x0` slices.

### Pinned upstream payloads and `Sileo.app` placement/hold

All upstream RootHide artifacts are downloaded on demand and verified against pinned SHA-256 digests (never committed as multi-megabyte archives to git):

| Artifact | Version / Source | Pinned SHA-256 | Placement / Handling |
| --- | --- | --- | --- |
| Procursus RootHide bootstrap | `1900` (`roothide.github.io`) | `73beee2f377199b522dc5cb201c913119bd80be8aa481d8a7cb1ef4d5b417eb6` | Extracted into unique `.jbroot-<16HEX>` (`bootstrap_roothide_1900.tar.zst` verified in `scripts/device_provision.py` when present) |
| ElleKit RootHide | `1.2-3` (`iphoneos-arm64e`, [`device/ellekit-roothide.pin`](../device/ellekit-roothide.pin)) | `741d3ffd332290c12b06a28f12e79443132203876d5539c7dd92ad18ab6a14d3` | Staged in `usr/lib/ellekit/` + `usr/lib/libellekit.dylib`, re-signed `flags=0x2`, installed via `dpkg -i` in `finalize`, verified by `dpkg-query` + `flags=0x2` |
| RootHide Sileo | `2.5.1-14` (`Dopamine-roothide`) | `ba1e5c2f07e58aadba1acfcff946472de74eb8a7d34fcc79f54101e6c22ff636` | Placed at `<jbroot>/Applications/Sileo.app` (NOT `/Applications/Sileo.app`), re-signed with Liter8's 8-entitlement profile (`get-task-allow` stripped, `flags=0x2`, `giveMeRoot` `04755`), installed via `dpkg -i`, overlaid and pinned with `apt-mark hold org.coolstar.sileo`, registered via `uicache -p "$JBROOT/Applications/Sileo.app"` (retaining Procursus `uikittools 2.1.8` `uicache` plus guarded `uicache -a`) |
| `libkrw0-dummy` | `roothide/Bootstrap` | `2e0054419a379ba3ca8d42f5769cbdcd1b85e5e753a73cf1204039472e0388b4` | Installed via `dpkg -i` during `finalize` to satisfy RootHide package dependencies |

---

## A13 TXM vs A12 `22H390` PPL hooking limits

| Platform / Profile | Code-Signing Enforcement | `MSHookMessageEx` / `%hook` / `method_setImplementation` / `__DATA,__interpose` | `MSHookFunction` / `%hookf` / `DobbyHook` (runtime `__TEXT` patching) |
| --- | --- | --- | --- |
| **A13 / iOS 27** (`n104ap`, `txm-boot-permissive`) | `TXMBootPermissiveResolver` + `TXMPermissiveFlagsResolver` enable permissive TXM debug-mapping and trust flags | Supported (hardware-unverified in RootHide mode) | Supported via permissive TXM (hardware-unverified in RootHide mode) |
| **A12 / iOS 18.7.12 `22H390`** (`d331pap`/`d331ap`, `ios18_7_12-22H390-d331`) | `KernelPPLTrustCacheResolver` + `KernelPPLRestrictedEntitlementsResolver`; **`kernel-codesign-invalid` is NOT registered** (`KernelCodeSigningResolver`) | **PPL-safe** (ObjC-only swizzling verified in rootless mode via `l8localauth`; hardware-unverified in RootHide mode) | **Faults (`CODESIGNING / Invalid Page`)** without `kernel-codesign-invalid` — deploy **ObjC-only** tweaks on `22H390` |

> [!IMPORTANT]
> On A12 `22H390`, `KernelCodeSigningResolver` (`kernel-codesign-invalid`) is absent from `ios18_7_12-22H390-d331`. Any tweak or daemon hook that modifies executable `__TEXT` pages at runtime via `MSHookFunction` / `%hookf` / `LHHookFunctions` / `DobbyHook` will crash the target process under PPL. Keep `22H390` tweaks strictly ObjC-only (`%hook`, `MSHookMessageEx`, `method_setImplementation`) or `__DATA,__interpose`.

---

## SSH PATH discovery and `setup-debugger`

- **No `/tmp/bin` symlinks:** In RootHide mode, [`device/boothelper/l8boot.c`](../device/boothelper/l8boot.c) suppresses `/tmp/bin` and `/tmp/usr/bin` symlinks and removes any stale symlinks found there.
- **Interactive root shells:** `fw setup-shell --jb-mode roothide` and `fw finalize --jb-mode roothide` install `/var/root/.profile` and `.zshrc` that dynamically discover `/var/jb` or a unique `/var/containers/Bundle/Application/.jbroot-*` and prepend `$JBROOT/usr/bin:$JBROOT/bin:$JBROOT/usr/sbin:$JBROOT/sbin` to `PATH`.
- **Non-interactive SSH commands:** Plain `ssh -p 2222 root@localhost <cmd>` runs with Dropbear's fixed `PATH` (without `<jbroot>/usr/bin`). Use `tools/sshdev '<cmd>'` (which resolves and exports `PATH` dynamically) or pass an explicit path under `<jbroot>`.
- **`fw setup-debugger --jb-mode roothide`:** Requires `fw finalize --jb-mode roothide` first (`roothide-fixlinks` present), installs `debugserver-16` directly from the RootHide Procursus APT repository (`apt-get install -y debugserver-16`), runs `roothide-fixlinks`, extracts stock entitlements from `<jbroot>/usr/lib/llvm-16/bin/debugserver`, merges `com.apple.private.{set-exception-port,thread-set-state,cs.debugger}`, re-signs `<jbroot>/usr/lib/llvm-16/bin/debugserver` in place with `ldid -Idebugserver -S -Cadhoc` (keeping `<jbroot>/usr/bin/debugserver-16` pointing at it), and **skips TrollStore Lite** (`com.opa334.trollstorehelper27` has no pinned `iphoneos-arm64e` RootHide package). Hardware breakpoints (`breakpoint set -H`) and exact-build `DeviceSupport` requirements from [Debugging platform daemons](design/DEBUGGING_PLATFORM_DAEMONS.md) still apply.

---

## Emergency SSH recovery

`dropbear` and `sshd` are compiled into `lhook`'s non-overridable `kHardDeny` list, so root SSH stays available even if a tweak misbehaves or the domestic software passcode is locked:

1. **Disable tweak injection for the current boot without rebooting:**
   ```sh
   tools/sshdev 'lhookctl disable && killall SpringBoard'
   ```
   (Or run `lhookctl disable && killall SpringBoard` inside an interactive root SSH session.)
2. **Prevent automatic injection enablement on future boots / userspace reboots:**
   ```sh
   ssh -p 2222 root@localhost 'rm -f /private/var/containers/Bundle/Application/.jbroot-*/.lhook_autoenable'
   ```
3. **Disable domestic software passcode (`l8localauth`) without the passcode or a reboot:**
   ```sh
   ssh -p 2222 root@localhost 'rm -f /private/var/containers/Bundle/Application/.jbroot-*/.liter8-localauth'
   ```
   Then swipe up on the Lock Screen (`l8localauth.dylib` reverts to stock pass-through on the next lock/auth check).

---

## Verification and hardware status

| Scope | Status | What is verified |
| --- | --- | --- |
| Swift core & CLI | **Host-verified** | `JailbreakMode` and `JBRand` checksum/validation (`Tests/Liter8CoreTests/Firmware/JailbreakModeTests.swift`), `--jb-mode` option scoping (`Tests/cli_assert.sh`), `LITER8_JB_MODE` scrubbing (`Tests/fw-workflow-integration.sh`) |
| Shared C & launchdhook | **Host & SDK-compile verified** | `device/common/l8_jbroot.h` (`Tests/l8-jbroot-tests.py`), `lhook_blacklist.h` XML/`bplist00`/cache/permissions + `lhookctl` + `lhook.c` stripping/self-cleanup + universal `arm64 + arm64e` iPhoneOS SDK build (`Tests/lhook-roothide-tests.py`), `l8boot` & `l8reboot` dual-mode host tests (`Tests/l8boot-tests.py`, `Tests/l8reboot-tests.py`) |
| Symlinks & Python workflow | **Host & mocked-SSH verified** | `roothide_fixlinks.py`, `roothide-fixlinks.sh`, dynamic `tweaksign.sh`, `ellekit-roothide.pin` (`Tests/roothide-fixlinks-tests.py`), `device_provision.py` & `device_userspace_reboot.py` probes/guards (`Tests/roothide-workflow-tests.py`) |
| On-device RootHide execution | **Hardware-unverified** | `fw bootstrap`, `fw provision`, `fw finalize`, Seatbelt token consumption in real iOS daemons and apps, `Sileo.app` launch from `<jbroot>/Applications/Sileo.app`, `@loader_path/.jbroot` `dlopen`, `lhookctl blacklist` on device, `l8reboot`, `--with-sep`, and `l8localauth` in RootHide mode on A13 iOS 27 and A12 `22H390` |

See also: [RootHide design spec](superpowers/specs/2026-12-17-roothide-mode-design.md), [Using the tweak loader](USING_TWEAKS.md), [Device provisioning](../device/README.md), and [Codebase guide](../CODEBASE_GUIDE.md).
