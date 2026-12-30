# RootHide Mode (`--jb-mode roothide`)

> [!NOTE]
> **Opt-in, device-tested.** Rootless (`/var/jb`) remains the default jailbreak layout across every `liter8 fw` subcommand. Opt-in `--jb-mode roothide` is **device-tested** and works at full feature parity with rootless mode (boot, root SSH, apt/Sileo, ElleKit tweaks, `--with-sep`, domestic software passcode, cellular/WiFi Calling, developer tools, plus RootHide's randomized `.jbroot-<16HEX>` dual-container layout, blacklist/whitelist, hiding hooks, `libroot`, and `fw roothide`). Hybrid iOS 27 (`24B156` on `22H390`) with OwnGoal Stripe `1900` APT alignment is also hardware-verified on `iPhone11,6` / `d331pap` (see [the hybrid run record](runs/IOS_27_2_24B156_D331PAP_HYBRID_XS_MAX.md)); fresh blank-`.jbroot-*` clean-install provisioning and `Irisin v5.1.11` runtime execution remain separately **hardware-unverified**.

RootHide mode places the Procursus bootstrap, ElleKit, tweaks, and Sileo and/or Irisin (selectable via `--pkg-manager <sileo|irisin|both>`) inside a cryptographically randomized, XOR-checksummed directory under `/private/var/containers/Bundle/Application/.jbroot-<16-UPPERCASE-HEX>`, eliminates static `/var/jb`, `/Applications/Sileo.app`, and `/tmp/bin` paths, and adds a pure-C per-app blacklist and injection environment cleanup inside PID 1 `lhook`.

---

## Layout invariants and design boundaries

When `--jb-mode roothide` is used:

- **Randomized jailbreak root:** `/private/var/containers/Bundle/Application/.jbroot-<16-UPPERCASE-HEX>` (exact 24-byte directory name). The 64-bit `jbrand` integer is non-zero and satisfies upstream `libroothide`'s XOR checksum (`(uint8_t)(val & 0xFF) == XOR(bytes 1..7)`). It must be a real root-owned directory (`0755`, `0:0`), never a symlink.
- **Dual-container `AppGroup` `/var` split:** Following upstream RootHide (`DOBootstrapper.m`), `install_bootstrap.sh --jb-mode roothide` relocates writable `<jbroot>/var` and `<jbroot>/tmp` into `/private/var/mobile/Containers/Shared/AppGroup/.jbroot-<16-UPPERCASE-HEX>/var` (with matching `jbrand`), linking `<jbroot>/private/var -> <secondary>/var`, `<jbroot>/var -> private/var`, `<jbroot>/tmp -> var/tmp`, and `<secondary>/.jbroot -> <jbroot>`. `lhook` mints a 3rd Seatbelt grant (`LITER8_SANDBOX_DATA_RW_TOKEN` / `com.apple.app-sandbox.read-write`) for `<secondary>` (with single-container `<jbroot>/var` fallback) so sandboxed processes such as `Preferences` can persist tweak settings and databases.
- **No `/var/jb`, `/Applications/Sileo.app`, or `/tmp/bin` symlinks:**
  - `/var/jb` and `/private/var/jb` are absent.
  - `Sileo.app` and/or `irisin.app` (and optional `RootHide.app` / `Patcher.app`) are installed inside `<jbroot>/Applications/`, never at `/Applications/` on the System volume.
  - `l8boot` does **not** create `/tmp/bin` or `/tmp/usr/bin` symlinks (and unlinks any pre-existing symlinks there) so `/tmp` never discloses `.jbroot-<16HEX>`.
- **Fail-closed mixed-mode guards:** `l8_jbroot_discover()`, `l8_jbroot_discover_secondary()`, `l8boot`, `l8reboot`, `l8roothide`, `scripts/device_userspace_reboot.py`, `scripts/device_roothide.py`, and provisioning scripts fail closed (`EEXIST` / non-zero exit) if `/var/jb` (or `/private/var/jb`) coexists with a `.jbroot-*` directory, if more than one `.jbroot-*` directory exists, if AppGroup has a mismatched `.jbroot-*`, or if `.jbroot-*` is a symlink.
- **Deliberate architecture boundaries (no kernel R/W `dyldhook` or `jbserver`):**
  - **No normal-boot kernel R/W `dyldhook`, `jbserver`, `hookd`, or `unsandbox()`:** Liter8 uses physical `.jbroot` symlinks, canonical `dlopen("<jbroot>/usr/lib/roothideinit.dylib")` preloading in `lhook`, `lhook` Seatbelt grants (`read`, `executable`, `read-write`), and pure-C `proc_pidpath` + `lhook_blacklist.h` evaluation instead of `tfp0` or `jbserver`.
  - **Pure-ObjC, PPL-safe daemon hiding hooks (`l8roothidehooks.dylib`):** Scoped strictly to `SpringBoard` and `lsd`, using ONLY `method_setImplementation` with exact arity/type-encoding guards (zero `MSHookFunction` / zero executable-page writes -> compatible with both A13 TXM and A12 `22H390` PPL) and marker-gated per-call by `<jbroot>/.liter8-roothide-hooks`.

---

## CLI usage and option scoping (`--jb-mode` and `--pkg-manager`)

### `--jb-mode <rootless|roothide>`

`JailbreakMode` ([`Sources/Liter8Core/Firmware/JailbreakMode.swift`](../Sources/Liter8Core/Firmware/JailbreakMode.swift)) defines `.rootless` (default) and `.roothide`.

In [`Sources/Liter8CLI/FirmwareCommands.swift`](../Sources/Liter8CLI/FirmwareCommands.swift), `--jb-mode <rootless|roothide>` is accepted on the seven `fw` subcommands below, while `fw roothide` implicitly runs in `.roothide` mode (`jailbreakModeActions` in `FirmwareScriptRunner.swift` covers all eight actions):

- `fw bootstrap`
- `fw provision`
- `fw hybrid-provision` (requires `--experimental`)
- `fw finalize`
- `fw setup-shell`
- `fw setup-debugger`
- `fw userspace-reboot`
- `fw roothide` (`status`, `blacklist`, `varclean`, `rerandomize` — inherently RootHide-only, no `--jb-mode` flag needed)

All other commands (`fw prepare`, `fw make-cfw`, `fw restore-cfw`, `fw get-rd`, `fw boot-rd`, `fw get-boot`, `fw boot`, `fw verify-cfw`, `fw prepare-rootfs`, `fw unmount-rootfs`, `fw capture-ticket`, and non-`fw` subcommands) reject `--jb-mode` at parse time.

[`Sources/Liter8CLI/FirmwareScriptRunner.swift`](../Sources/Liter8CLI/FirmwareScriptRunner.swift) unconditionally scrubs any inherited `LITER8_JB_MODE` variable from the parent environment before explicitly setting `LITER8_JB_MODE=rootless` or `LITER8_JB_MODE=roothide` for those eight actions (and leaving it unset everywhere else).

### `--pkg-manager <sileo|irisin|both>`

`PackageManager` (`Sources/Liter8Core/Firmware/PackageManager.swift`, `LITER8_PKG_MANAGER`) defines `.sileo`, `.irisin`, and `.both`.

In [`Sources/Liter8CLI/FirmwareCommands.swift`](../Sources/Liter8CLI/FirmwareCommands.swift), `--pkg-manager <sileo|irisin|both>` is accepted **only** on the four provisioning and finalization `fw` subcommands:

- `fw bootstrap`
- `fw provision`
- `fw hybrid-provision` (requires `--experimental`)
- `fw finalize`

All other `fw` and non-`fw` subcommands reject `--pkg-manager` at parse time. [`Sources/Liter8CLI/FirmwareScriptRunner.swift`](../Sources/Liter8CLI/FirmwareScriptRunner.swift) unconditionally scrubs any inherited `LITER8_PKG_MANAGER` variable from the parent environment and forwards the resolved value only for those four actions. When `--pkg-manager` is omitted:

- **iOS 27+ or hybrid iOS 27** (major product version `>= 27`, `action == "hybrid-provision"`, `LITER8_HYBRID_IOS27 == "1"`, or `Ramdisk/liter8-boot.json` declaring `kernelPlan == "boot-hybrid-sep"`): defaults to **`irisin`** (`Lakr233/Irisin` `v5.1.11`, **hardware-unverified**).
- **Homogeneous iOS 18** (`22H390` without hybrid): defaults to **`sileo`** (pass `--pkg-manager irisin` or `--pkg-manager both` to opt in).

### Operator sequence

> [!CAUTION]
> `fw restore-cfw` performs an erase restore and wipes all data on the device. For multi-board targets such as iPhone XS Max (`d331pap`, `22H390`, `.reviewed`), pass `--board d331pap` to every `fw` invocation (add `--experimental` only for experimental boards such as `d331ap`, `d421ap`, or `d431ap`).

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
   Pass `--with-sep` to `fw provision --jb-mode roothide` (and `fw get-boot` / `fw finalize`) when using live hardware SEPOS. Pass `--pkg-manager <sileo|irisin|both>` to `fw bootstrap` / `fw provision` / `fw finalize` (or `fw hybrid-provision` on hybrid iOS 27 — see [the hybrid iOS 27 runbook](runs/IPHONE11_6_IOS27_HYBRID_RUNBOOK.md)) to override the per-OS default (`irisin` on iOS 27 / hybrid, `sileo` on homogeneous iOS 18).
3. **Normal boot and first-boot finalize:**
   ```sh
   .build/release/liter8 fw get-boot
   .build/release/liter8 fw boot
   # Wait for SSH over USB (iproxy 2222:22) on the booted OS, then:
   .build/release/liter8 fw finalize --jb-mode roothide --check
   .build/release/liter8 fw finalize --jb-mode roothide
   .build/release/liter8 fw finalize --jb-mode roothide --check
   ```
4. **Optional post-finalize helpers & RootHide management (`fw roothide`):**
   ```sh
   .build/release/liter8 fw setup-shell --jb-mode roothide
   .build/release/liter8 fw setup-debugger --jb-mode roothide
   .build/release/liter8 fw userspace-reboot --jb-mode roothide --check
   .build/release/liter8 fw userspace-reboot --jb-mode roothide

   # Live RootHide management over normal-boot SSH (refuses SSHRD):
   .build/release/liter8 fw roothide status
   .build/release/liter8 fw roothide blacklist list
   .build/release/liter8 fw roothide blacklist add com.example.bank
   .build/release/liter8 fw roothide blacklist mode whitelist
   .build/release/liter8 fw roothide varclean --check
   .build/release/liter8 fw roothide varclean
   .build/release/liter8 fw roothide rerandomize --check
   .build/release/liter8 fw roothide rerandomize --reboot
   ```

---

## Architecture

### Shared C runtime discovery (`device/common/l8_jbroot.h`)

A single pure-C99, Foundation-free header ([`device/common/l8_jbroot.h`](../device/common/l8_jbroot.h)) serves both System binaries and sandboxed shims:

- **System helpers (`l8_jbroot_discover`):** Used by PID 1 `lhook`, `lhookctl`, `systemhook_icon`, `sbextissue`, `l8boot`, `l8reboot`, `ddiwatch`, `l8sepbag`, and `l8hybrid27.dylib`. Checks `/private/var/jb` (`is_roothide = 0`) and `/private/var/containers/Bundle/Application/.jbroot-<16HEX>` (`is_roothide = 1`), validating directory ownership (`uid == 0`), non-symlink status (`lstat` + `S_ISDIR`), and the 64-bit `jbrand` XOR checksum (`l8_jbroot_is_valid_name`), while ignoring 36-character app bundle UUID directories. Fails closed with `EEXIST` if both layouts or multiple `.jbroot-*` directories exist, and `ENOENT` if neither is present.
- **Hybrid iOS 27 RootHide markers (`l8hybrid27.dylib` & PID 1 `lhook`):** Both [`device/hybrid27fix/l8hybrid27.c`](../device/hybrid27fix/l8hybrid27.c) and [`device/launchdhook/lhook.c`](../device/launchdhook/lhook.c) (`hybrid27_should_inject(const char *jbroot)`) resolve `<jbroot>/.liter8-hybrid27` (and `<jbroot>/.liter8-hybrid27-product`) dynamically via `l8_jbroot.h` alongside System `/usr/lib/.liter8-hybrid27-pid1`, eliminating hardcoded `/private/var/jb` leaks in RootHide mode. In SSHRD, `fw hybrid-provision --experimental --jb-mode roothide` discovers the unique XOR-validated `.jbroot-<16HEX>` under `/mnt2/containers/Bundle/Application/` (failing closed on `/mnt2/jb`, symlinks, invalid checksums, or zero/multiple roots), arms `<jbroot>/.liter8-hybrid27` without creating `/mnt2/jb`, and `--rollback` disarms both System and `<jbroot>` markers.
- **Sandboxed `TweakInject` shims (`l8_jbroot_from_dso`):** Used by `l8ctkd`, `l8act`, `l8icloud`, `l8cdp`, `l8localauth`, `l8persona`, and `l8acmuc` to locate `<jbroot>` (markers and `etc/l8sepbag.kb`) via `dladdr()` on an in-image address, stripping `/usr/lib/TweakInject/` (or `/usr/lib/ellekit/`, `/usr/lib/`) and validating with `l8_jbroot_is_valid_path()`. This performs zero directory scans and reads zero environment variables. When built with `LITER8_JB_MODE=roothide`, each shim's `build.sh` uses `-install_name @rpath/<name>.dylib`. `device/acmucfix/` (`l8acmuc`) is research-only and is not deployed: it is absent from `TWEAK_SET`, and the domestic passcode design rejected it in favour of `l8localauth` ([`docs/superpowers/specs/2026-12-17-domestic-passcode-design.md`](superpowers/specs/2026-12-17-domestic-passcode-design.md)).

### PID 1 `lhook`, per-app blacklist, and `lhookctl blacklist`

- **Dynamic root, Seatbelt grants, canonical `roothideinit.dylib` preload, `_SafeMode`, & path redirection ([`device/launchdhook/lhook.c`](../device/launchdhook/lhook.c)):** PID 1 caches the validated `<jbroot>` once `/private/var` mounts (retrying while `ENOENT`, failing closed on `EEXIST`) and resolves `.lhook_enabled`, `.lhook_debug`, `.safe_mode`, `tmp/lhook.log`, `etc/lhook.deny`, `etc/roothide.blacklist`, `var/mobile/Library/RootHide/RootHideConfig.plist`, `usr/lib/roothideinit.dylib`, and `usr/lib/TweakLoader.dylib` relative to `<jbroot>`. Allowed RootHide spawns receive `com.apple.app-sandbox.read`, `com.apple.sandbox.executable` (for `<jbroot>`), and `com.apple.app-sandbox.read-write` (for secondary AppGroup `<secondary>` or single-container `<jbroot>/var`), plus transient `__LHOOK_ROOT=<jbroot>`. In RootHide children, `liter8_load_tweaks()` preloads canonical `<jbroot>/usr/lib/roothideinit.dylib` before `TweakLoader.dylib` (preventing upstream `assert(is_jbroot_name)` aborts), honors Choicy `_SafeMode=1`/`_MSSafeMode=1` and `<jbroot>/.safe_mode`, and redirects `CFFIXED_USER_HOME` (and launchd `cwd` from `/`) for binaries spawned from inside `<jbroot>`.
- **Pure-C app blacklist + upstream `RootHideConfig.plist` & default whitelist mode ([`device/launchdhook/lhook_blacklist.h`](../device/launchdhook/lhook_blacklist.h)):**
  - `lhook_extract_app_bundle()` recognizes container app paths under `/var/containers/Bundle/Application/<36-char-UUID>/<Name>.app/...` (including `.app/PlugIns/<Ext>.appex/...`), rejecting 24-character `.jbroot-<16HEX>` directories.
  - `lhook_read_bundle_id()` reads `<bundle>/Info.plist` with `O_RDONLY | O_NOFOLLOW` (bounded at 256 KB) and extracts `CFBundleIdentifier` in pure C99 from both XML plists and binary `bplist00` plists (ASCII and UTF-16BE), returning `-1` cleanly on malformed or truncated inputs without CoreFoundation/Foundation in PID 1. Under `whitelistMode`, an unreadable or oversized `Info.plist` on a containerized `<UUID>/*.app` **fails closed** (returns blacklisted) so unidentified apps are never silently injected.
  - `lhook_is_blacklisted()` reads BOTH `<jbroot>/etc/roothide.blacklist` (root-owned regular file, `<= 64 KB`) AND upstream `<jbroot>/var/mobile/Library/RootHide/RootHideConfig.plist` (XML or `bplist00`, `<= 256 KB`, written by `RootHideManagerApp` or `lhookctl`, supporting `appconfig`, `blacklistDisabled`, and `settings.whitelistMode` with builtin exemptions for Sileo, RootHide Manager, Patcher, Zebra, TrollStore, TrollStore Lite, Irisin, and iGhostVT).
  - Fresh RootHide installs (`device/install_bootstrap.sh --jb-mode roothide`) seed `RootHideConfig.plist` with `settings.whitelistMode = true` when absent (never overwriting an existing config), keeping containerized third-party App Store apps uninjected and hidden from jailbreak apps/schemes by default while leaving `com.apple.*` and builtin jailbreak apps unaffected. Opt an individual app in via `fw roothide blacklist remove <bundleID>` (or RootHide Manager), or switch back to opt-out via `fw roothide blacklist mode blacklist`.
- **Hard deny, stripping, scoped auxiliary inserts, and child env cleanup:**
  - `kHardDeny` (13 boot/SSH/signing/trust/persona daemons, including `launchd`, `amfid`, `trustd`, `securityd`, `usermanagerd`, `dropbear`, and `sshd`) and `<jbroot>/etc/lhook.deny` run before `lhook_is_blacklisted()`.
  - `systemhook.dylib` is inserted strictly for `iconservicesagent` (not every injected process). `l8hybrid27.dylib` is excluded from containerized `<UUID>/*.app` (and `PlugIns/*.appex`) and honors `DISABLE_TWEAKS=1` for non-boot-critical processes while staying active for core hybrid daemons (`backboardd`, `SpringBoard`, `audiomxd`, `hapticd`, `mediaserverd`, `videocodecd`, `mediaplaybackd`, `replayd`, `cameracaptured`, `coreauthd`). For early-boot/session-off `xpcproxy` spawns with `l8hybrid27.dylib` armed, `lhook` is co-inserted with zero tokens and zero tweak loading solely so `l8hybrid27.dylib` survives `xpcproxy`'s `posix_spawn(SETEXEC)` into target system daemons (still omitting containerized `<UUID>/*.app`).
  - PID 1 proof-of-load `lhook.log` is created/tightened to mode `0600`, and `.liter8-hybrid27-donor.state` is written with mode `0600`.
  - On denied, blacklisted, or non-injecting spawns, `lhook` strips `/usr/lib/lhook`, `/usr/lib/systemhook.dylib`, and `/usr/lib/l8hybrid27.dylib` from `DYLD_INSERT_LIBRARIES`, strips `LITER8_SANDBOX_READ_TOKEN`, `LITER8_SANDBOX_EXEC_TOKEN`, `LITER8_SANDBOX_DATA_RW_TOKEN`, `__LHOOK_ROOT`, `_SafeMode`, and `_MSSafeMode`, and issues no sandbox tokens.
  - In allowed children, `liter8_load_tweaks()` saves tokens in-process (for sandboxed re-spawners such as `xpcproxy`) and immediately `unsetenv`s all `LITER8_SANDBOX_*` tokens, `__LHOOK_ROOT`, `_SafeMode`/`_MSSafeMode` (in RootHide mode), and its own `DYLD_INSERT_LIBRARIES` entries before calling `dlopen` and entering `main()`.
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
  lhookctl blacklist mode [blacklist|whitelist|off]
  ```
  `lhookctl blacklist` validates entries against control characters, whitespace, and leading `#`, updates `<jbroot>/etc/roothide.blacklist` atomically (`0644`), syncs bundle-ID entries and policy modes with `<jbroot>/var/mobile/Library/RootHide/RootHideConfig.plist`, and exits `0` from `check` when matched (`1` otherwise).

### Pure-ObjC daemon hiding hooks (`device/roothidehooks/`), `libroot.dylib`, & `/usr/local/bin/l8roothide`

- **Daemon hiding hooks ([`device/roothidehooks/l8roothidehooks.m`](../device/roothidehooks/l8roothidehooks.m)):** Scoped via `l8roothidehooks.plist` strictly to `SpringBoard` and `lsd`, using ONLY `method_setImplementation` with exact argument-count and type-encoding guards (100% PPL-safe on A12 `22H390`, TXM-safe on A13 iOS 27). Gated per-call by root-owned `<jbroot>/.liter8-roothide-hooks` (armed by `fw finalize --jb-mode roothide`, instant SSH kill switch by unlinking that marker). Redirects non-Apple SplashBoard snapshots into `<jbroot>/var/mobile/Library/SplashBoard/Snapshots/` and hides jailbreak apps/URL schemes (`sileo://`, `cydia://`, `zbra://`, `filza://`, `roothide://`, and dynamically discovered `<jbroot>` schemes) from blacklisted caller PIDs via `proc_pidpath` + `lhook_is_blacklisted()`. `l8boot` restarts `lsd` alongside `SpringBoard` on repeat boots when `.liter8-roothide-hooks` is armed.
- **RootHide-only `cfprefsd` preference redirection ([`device/cfprefshook/l8cfprefshook.m`](../device/cfprefshook/l8cfprefshook.m)):** Scoped via `l8cfprefshook.plist` strictly to `cfprefsd`, refusing rootless `/var/jb` (`is_roothide == 1` required) and gated both at init time and per-call by root-owned `<jbroot>/.liter8-cfprefsd-hook`. Redirects non-Apple/non-system preference plists under `/var/<user>/Library/Preferences/` into `<jbroot>/var/<user>/Library/Preferences/` (preserving `com.apple.*` — including Liter8's `com.apple.remotepairing` — and upstream's 25 system plist names) while denying redirection for blacklisted XPC clients via `proc_pidpath_audittoken` + `lhook_is_blacklisted()`. Because `__CFPrefsGetPathForTriplet` requires `MSHookFunction`, `l8cfprefshook` checks `uname().version` and stays dormant on A12 `T8020` PPL (where `kernel-codesign-invalid` is absent) unless `<jbroot>/.liter8-cfprefsd-hook-allow-ppl` is explicitly set; `fw finalize --jb-mode roothide` arms it only on non-`T8020` (e.g. A13 iOS 27 TXM) and `l8boot` restarts `cfprefsd` on repeat boots only when `.liter8-cfprefsd-hook` is armed.
- **`fw get-boot --with-sep --tfp0` (`boot-sep-tfp0`, hardware-unverified):** Profiles with `supportsTFP0KernelTaskPort: true` (A13 `n104ap` `24A446`/`24B119`/`24C5037i`, and A12 `22H390` `d331pap`/`d331ap` from resolver verification only) can combine `--with-sep` and `--tfp0` to build `kernel-boot-sep-tfp0` (live SEPOS `AppleKeyStore` passthrough + `task_for_pid(0)` KRW) alongside the `normal-sep` DeviceTree; profiles without `supportsTFP0KernelTaskPort` still fail closed.
- **`libroot.dylib` compatibility shim ([`device/libroot/libroot.c`](../device/libroot/libroot.c)):** Pure-C99 universal `arm64 + arm64e` dylib installed at `<jbroot>/usr/lib/libroot.dylib` (`@loader_path/.jbroot/usr/lib/libroot.dylib`, `flags=0x2`, zero `jbserver`), exporting standard `libroot_get_*` and `libroot_dyn_*` symbols via `l8_jbroot_from_dso()` and `kern.bootsessionuuid`.
- **System-volume management helper ([`device/roothide/l8roothide.c`](../device/roothide/l8roothide.c)):** Installed at `/usr/local/bin/l8roothide` (on System so `rerandomize` never renames its own running image). Provides `l8roothide status`, `l8roothide varclean [--check]` (curated upstream `VarCleanRules.json` trace scanner/cleaner with Apple + Liter8 system allowlists protecting `/var/dropbear`, `jbboot.log`, `sbext.*`, and `.jbroot-*`), and `l8roothide rerandomize [--check] [--reboot]` (atomically rotates primary + AppGroup `.jbroot-<16HEX>` with rollback, updates dual-container symlinks, dpkg hook configs, `master.passwd`, runs `roothide-fixlinks` + `uicache -p`, and optionally triggers `l8reboot` with zero DFU trip).

### `@loader_path/.jbroot` symlinks and `tweaksign`

Without kernel R/W `dyldhook`, stock `dyld` resolves `@loader_path/.jbroot/...` links found inside RootHide packages using real relative `.jbroot` symlinks on disk:

- **Host normalizer ([`device/roothide_fixlinks.py`](../device/roothide_fixlinks.py)):** Converts internal absolute symlinks (such as `usr/lib/TweakLoader.dylib -> /usr/lib/ellekit/libinjector.dylib`) into relative links (rejecting any `..` traversal escaping `<jbroot>`), creates `<jbroot>/.jbroot -> .`, and synthesizes relative `.jbroot` symlinks in runtime directories and every directory containing a Mach-O file (`--check` exits non-zero on any missing `.jbroot` link or unconverted internal symlink).
- **On-device dpkg hooks ([`device/tweaksign/roothide-fixlinks.sh`](../device/tweaksign/roothide-fixlinks.sh) and [`device/tweaksign/tweaksign.sh`](../device/tweaksign/tweaksign.sh)):**
  - `roothide-fixlinks` runs as a `dpkg` post-invoke hook before `tweaksign`, normalizing newly installed `iphoneos-arm64e` packages and creating `.jbroot` links.
  - `tweaksign` derives `JBROOT` from `$0`; in RootHide mode it re-signs `flags=0x0` Mach-O files (`ldid -S -Cadhoc`, `flags=0x2`) across `usr/lib/TweakInject`, `usr/lib/ellekit`, `usr/lib/libellekit.dylib`, and `Library/PreferenceBundles`. This is required because upstream `ellekit_1.2-3` ships `flags=0x0` slices.

### Pinned upstream payloads and package-manager placement/hold

All upstream RootHide artifacts are downloaded on demand and verified against pinned SHA-256 digests (never committed as multi-megabyte archives to git):

| Artifact | Version / Source | Pinned SHA-256 | Placement / Handling |
| --- | --- | --- | --- |
| OwnGoal Stripe RootHide bootstrap | latest `1900` (`stripe.owngoal.dev`, [`owngoal-dev/owngoal-stripe`](https://github.com/owngoal-dev/owngoal-stripe), `0BSD`) | unpinned by default (optional `LITER8_ROOTHIDE_BOOTSTRAP_SHA256`) | Fetched over HTTPS on demand via `curl -z` (`install_bootstrap.sh`); validated structurally (`zstd` magic, root-relative paths, no traversal/special files/forbidden `/var/jb` links, core `7` setuid binaries `04755` `0:0`, `launchctl` weak-import check, `roothide_fixlinks.py`, `owngoal-procursus.gpg`). Base setup matches `vphone-cli`'s `ensureRootHideBase` (`dev -> /dev`, `rootfs -> /`, `tmp` `1777`, `var/root` `0700`, `pwd.db`/`spwd.db` + `id root`, `ssh-keygen -A` when `/etc/ssh` exists). Case-colliding `usr/share/terminfo/` entries are skipped only during macOS host staging while preserved verbatim in the repacked archive. Snapshot verified 2026-12-30 (isolated staging on `iPhone11,6` `24B156`/`22H390`, `6,644` entries, both `N/NCR260VT300WPP` and `n/ncr260vt300wpp` intact, `7` core setuids `04755` `0:0`, `launchctl 1:1.2.0-2` `rc=0`, `gpgv` verified `InRelease` `GPGV_RC=0`, `20,979,653` B, SHA-256 `217da066…febe24`, `70` pkgs, `400/400` Mach-Os `flags=0x2`); fresh live-jbroot `prep_bootstrap.sh`/`apt update` run remains unverified |
| ElleKit RootHide | `1.2-3` (`iphoneos-arm64e`, [`device/ellekit-roothide.pin`](../device/ellekit-roothide.pin)) | `741d3ffd332290c12b06a28f12e79443132203876d5539c7dd92ad18ab6a14d3` | Staged in `usr/lib/ellekit/` + `usr/lib/libellekit.dylib`, re-signed `flags=0x2`, installed via `dpkg -i` in `finalize`, verified by `dpkg-query` + `flags=0x2` |
| RootHide Sileo | `2.5.1-14` (`Dopamine-roothide`) | `ba1e5c2f07e58aadba1acfcff946472de74eb8a7d34fcc79f54101e6c22ff636` | Placed at `<jbroot>/Applications/Sileo.app` (NOT `/Applications/Sileo.app`), re-signed with Liter8's 8-entitlement profile (`get-task-allow` stripped, `flags=0x2`, `giveMeRoot` `04755`), installed via `dpkg -i`, overlaid and pinned with `apt-mark hold org.coolstar.sileo`, registered via `uicache -p "$JBROOT/Applications/Sileo.app"` (retaining Procursus `uikittools 2.1.8` `uicache` plus guarded `uicache -a`) |
| Irisin RootHide | `5.1.11` (`iphoneos-arm64e`, `Lakr233/Irisin`, [`device/irisin.pin`](../device/irisin.pin)) | `fc2ab90a57c713dae973bad016fd172b03c3637b37f3f70c309aefad24451740` | Placed at `<jbroot>/Applications/irisin.app` (plus `usr/libexec/{irisind,irisin-install}`, `usr/bin/irisin-cli`, `Library/LaunchDaemons/wiki.qaq.irisind.plist`); `/var/jb/usr/lib` stripped from `irisin` `LC_RPATH` (retaining `@loader_path/.jbroot/usr/lib`), zero `get-task-allow` verified across all 4 executables, ad-hoc signed (`flags=0x2`) preserving extracted entitlements, `roothide_fixlinks.py` applied, installed via `dpkg -i`, overlaid with `.jbroot -> ../../.jbroot`, held with `apt-mark hold wiki.qaq.irisin`, and registered once via `uicache -p "$JBROOT/Applications/irisin.app"` (guarded by `$JBROOT/.liter8-irisin-registered`) |
| `libkrw0-dummy` | `roothide/Bootstrap` | `2e0054419a379ba3ca8d42f5769cbdcd1b85e5e753a73cf1204039472e0388b4` | Installed via `dpkg -i` during `finalize` to satisfy RootHide package dependencies |
| RootHide Manager | `1.4.0` (`Dopamine-roothide`, optional) | `51c2b92260921908bd281bc06285196a2ae73e4d51258fe5f2db10dd5d21dca7` | Zero-`jbserver` GUI app (uses persona 99 + `RootHideConfig.plist`); host-sanitized to 8 entitlements (`flags=0x2`, `get-task-allow` stripped), installed & held in `<jbroot>/Applications/RootHide.app` when fetched |
| RootHide Patcher | `2.1.4-1+debug` (`roothide.github.io`, optional) | `40b9aaddd4bd3a294337cc7694c57dbd3496714c3871c6c1c4646c72abc1ee86` | Rootless `.deb` converter app; host-sanitized to 8 entitlements (`flags=0x2`, `get-task-allow` stripped), installed & held in `<jbroot>/Applications/Patcher.app` when fetched |

> [!NOTE]
> Unlike `Sileo.app`, `RootHide.app`, and `Patcher.app` (which are re-signed with Liter8's 8-entitlement profile), Irisin `v5.1.11` retains its extracted upstream entitlements (with zero `get-task-allow`) because `Applications/irisin.app` authenticates over Mach XPC (`wiki.qaq.irisind`) to `usr/libexec/irisind` and `usr/libexec/irisin-install` (`IcliKit`). In rootless mode, `device/irisin.pin` separately pins `wiki.qaq.irisin_5.1.11_iphoneos-arm64.deb` (SHA-256 `46d8bc6d341799fbb62946481801cf091483d35e7ac4451c40f8d960e64308db`). All on-device Irisin runtime behavior remains **hardware-unverified**; see [`IRISIN_PACKAGE_MANAGER.md`](research/IRISIN_PACKAGE_MANAGER.md).

---

## A13 TXM vs A12 `22H390` PPL hooking limits

| Platform / Profile | Code-Signing Enforcement | `MSHookMessageEx` / `%hook` / `method_setImplementation` / `__DATA,__interpose` | `MSHookFunction` / `%hookf` / `DobbyHook` (runtime `__TEXT` patching) |
| --- | --- | --- | --- |
| **A13 / iOS 27** (`n104ap`, `txm-boot-permissive`) | `TXMBootPermissiveResolver` + `TXMPermissiveFlagsResolver` enable permissive TXM debug-mapping and trust flags | Supported (device-tested in both rootless and RootHide modes) | Supported via permissive TXM (device-tested in both rootless and RootHide modes) |
| **A12 / iOS 18.7.12 `22H390`** (`d331pap`/`d331ap`, `ios18_7_12-22H390-d331`) | `KernelPPLTrustCacheResolver` + `KernelPPLRestrictedEntitlementsResolver`; **`kernel-codesign-invalid` is NOT registered** (`KernelCodeSigningResolver`) | **PPL-safe** (ObjC-only swizzling device-tested in both rootless and RootHide modes) | **Faults (`CODESIGNING / Invalid Page`)** without `kernel-codesign-invalid` — deploy **ObjC-only** tweaks on `22H390` |

> [!IMPORTANT]
> On A12 `22H390`, `KernelCodeSigningResolver` (`kernel-codesign-invalid`) is absent from `ios18_7_12-22H390-d331`. Any tweak or daemon hook that modifies executable `__TEXT` pages at runtime via `MSHookFunction` / `%hookf` / `LHHookFunctions` / `DobbyHook` will crash the target process under PPL. Keep `22H390` tweaks strictly ObjC-only (`%hook`, `MSHookMessageEx`, `method_setImplementation`) or `__DATA,__interpose`.

---

## SSH PATH discovery and `setup-debugger`

- **No `/tmp/bin` symlinks:** In RootHide mode, [`device/boothelper/l8boot.c`](../device/boothelper/l8boot.c) suppresses `/tmp/bin` and `/tmp/usr/bin` symlinks and removes any stale symlinks found there.
- **Interactive root shells:** `fw setup-shell --jb-mode roothide` and `fw finalize --jb-mode roothide` install `/var/root/.profile` and `.zshrc` that dynamically discover `/var/jb` or a unique `/var/containers/Bundle/Application/.jbroot-*` and prepend `$JBROOT/usr/bin:$JBROOT/bin:$JBROOT/usr/sbin:$JBROOT/sbin` to `PATH`.
- **Non-interactive SSH commands:** Plain `ssh -p 2222 root@localhost <cmd>` runs with Dropbear's fixed `PATH` (without `<jbroot>/usr/bin`). Use `tools/sshdev '<cmd>'` (which resolves and exports `PATH` dynamically) or pass an explicit path under `<jbroot>`.
- **`fw setup-debugger --jb-mode roothide`:** Requires `fw finalize --jb-mode roothide` first (`roothide-fixlinks` present), installs `debugserver-14` directly from the RootHide Procursus APT repository (`apt-get install -y debugserver-14`), runs `roothide-fixlinks`, extracts stock entitlements from `<jbroot>/usr/lib/llvm-14/bin/debugserver`, merges `com.apple.private.{set-exception-port,thread-set-state,cs.debugger}`, re-signs `<jbroot>/usr/lib/llvm-14/bin/debugserver` in place with `ldid -Idebugserver -S -Cadhoc` (keeping `<jbroot>/usr/bin/debugserver-14` pointing at it), and **skips TrollStore Lite** (`com.opa334.trollstorehelper27` has no pinned `iphoneos-arm64e` RootHide package). Hardware breakpoints (`breakpoint set -H`) and exact-build `DeviceSupport` requirements from [Debugging platform daemons](design/DEBUGGING_PLATFORM_DAEMONS.md) still apply.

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

4. **Disable SpringBoard/lsd or `cfprefsd` hiding hooks immediately:**
   ```sh
   ssh -p 2222 root@localhost 'rm -f /private/var/containers/Bundle/Application/.jbroot-*/.liter8-roothide-hooks /private/var/containers/Bundle/Application/.jbroot-*/.liter8-cfprefsd-hook'
   ```
   (Both `l8roothidehooks.dylib` and `l8cfprefshook.dylib` check their markers per-call and revert immediately to 100% stock pass-through.)
5. **Disable hybrid iOS 27 compatibility shims (`l8hybrid27.dylib`) immediately:**
   ```sh
   ssh -p 2222 root@localhost 'rm -f /private/var/containers/Bundle/Application/.jbroot-*/.liter8-hybrid27 /private/var/containers/Bundle/Application/.jbroot-*/.liter8-hybrid27-product'
   ```
   (Or run `fw hybrid-provision --experimental --jb-mode roothide --rollback` from SSHRD to disarm both System `/mnt1/usr/lib/.liter8-hybrid27-pid1` and `<jbroot>/.liter8-hybrid27`.)

---

## Verification and hardware status

| Scope | Status | What is verified |
| --- | --- | --- |
| Swift core & CLI | **Host-verified** | `JailbreakMode` and `JBRand` checksum/validation (`Tests/Liter8CoreTests/Firmware/JailbreakModeTests.swift`), `--jb-mode` & `fw roothide` option scoping (`Tests/cli_assert.sh`), `LITER8_JB_MODE` scrubbing (`Tests/fw-workflow-integration.sh`) |
| Shared C, `lhook`, `l8roothidehooks`, `l8cfprefshook`, `libroot`, `l8roothide` | **Host & SDK-compile verified** | `device/common/l8_jbroot.h` primary + AppGroup secondary (`Tests/l8-jbroot-tests.py`), `lhook_blacklist.h` XML/`bplist00` + `RootHideConfig.plist` + whitelist mode + `lhookctl` + `lhook.c` 3-grant/SafeMode/`roothideinit.dylib` preload + iPhoneOS SDK build (`Tests/lhook-roothide-tests.py`), `device/roothidehooks/build.sh`, `device/cfprefshook/build.sh`, `device/libroot/build.sh`, `device/roothide/build.sh`, `l8boot` & `l8reboot` dual-mode host tests (`Tests/l8boot-tests.py`, `Tests/l8reboot-tests.py`) |
| Symlinks & Python workflow | **Host & mocked-SSH verified** | `roothide_fixlinks.py` (incl. dual-container AppGroup preservation & foreign-root rejection), `roothide-fixlinks.sh`, dynamic `tweaksign.sh`, `ellekit-roothide.pin` (`Tests/roothide-fixlinks-tests.py`), `device_provision.py`, `device_userspace_reboot.py`, and `device_roothide.py` probes/guards (`Tests/roothide-workflow-tests.py`, `Tests/provision-guards-tests.py`) |
| On-device RootHide execution | **Device-tested** | Full feature parity with rootless mode on device: `fw bootstrap`, `fw provision`, `fw finalize`, `fw setup-shell`, `fw setup-debugger`, `fw roothide`, dual-container AppGroup Seatbelt RW grants, canonical `roothideinit.dylib` + `Sileo.app`/`RootHide.app`/`Patcher.app`, `l8roothidehooks` (`SpringBoard`/`lsd`), `l8cfprefshook` (`cfprefsd` on TXM), `l8roothide` (`status`/`varclean`/`rerandomize`), `--with-sep`, `l8localauth`, and tweaks |
| Hybrid iOS 27 & Irisin `v5.1.11` | **Hardware-unverified** | `fw hybrid-provision --jb-mode roothide`, dynamic `<jbroot>/.liter8-hybrid27` on hybrid iOS 27 (`24B156` on `22H390`), and Irisin `v5.1.11` (`Applications/irisin.app`, `wiki.qaq.irisind` Mach XPC, `irisin-install` `IcliKit` registration) remain separately hardware-unverified |

See also: [RootHide design spec](superpowers/specs/2026-12-17-roothide-mode-design.md), [RootHide Phase 2 completion design spec](superpowers/specs/2026-12-17-roothide-phase2-design.md), [Hybrid iOS 27 RootHide + Irisin plan](plans/IOS27_ROOTHIDE_IRISIN_PLAN.md), [Irisin package manager research](research/IRISIN_PACKAGE_MANAGER.md), [iPhone XS Max hybrid iOS 27.2.1 bring-up runbook](runs/IPHONE11_6_IOS27_HYBRID_RUNBOOK.md), [Using the tweak loader](USING_TWEAKS.md), [Device provisioning](../device/README.md), and [Codebase guide](../CODEBASE_GUIDE.md).
