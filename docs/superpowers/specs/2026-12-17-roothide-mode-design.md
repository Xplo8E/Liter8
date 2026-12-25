# RootHide Jailbreak Mode Design for Liter8

**Date:** 2026-12-17
**Status:** Approved for autonomous implementation (`/goal` — rulings recorded below)
**Target Hardware:** A13 / iOS 27 (`n104ap`, `d421ap`, `d431ap` — TXM `boot-permissive`) and A12 / iOS 18.7.12 (`22H390` `d331pap`/`d331ap` — PPL without runtime code-page patching)
**Evidence State:** Design and host/compile/mock verification only. **All on-device RootHide execution is hardware-unverified** until an operator tests on real hardware.

**Primary-Source Research References:**
- [ROOTHIDE_UPSTREAM_ARCHITECTURE.md](../../research/ROOTHIDE_UPSTREAM_ARCHITECTURE.md)
- [ROOTHIDE_RUNTIME_AND_HOOKS.md](../../research/ROOTHIDE_RUNTIME_AND_HOOKS.md)
- [ROOTHIDE_LITER8_INTEGRATION.md](../../research/ROOTHIDE_LITER8_INTEGRATION.md)
- [ROOTHIDE_BOOTSTRAP_AND_PACKAGING.md](../../research/ROOTHIDE_BOOTSTRAP_AND_PACKAGING.md)

---

## 1. Intent & Why

Liter8 currently implements a rootless jailbreak layout anchored at `/var/jb` (`/private/var/jb`), using Procursus `iphoneos-arm64`, `/Applications/Sileo.app` on the System volume, `/tmp/bin` and `/tmp/usr/bin` Dropbear PATH symlinks, and basename-only `lhook.deny` process filtering. While effective for jailbreak operation, this layout exposes static, well-known jailbreak indicators (`/var/jb`, `/Applications/Sileo.app`, `/tmp/bin`, `DYLD_INSERT_LIBRARIES` / `LITER8_SANDBOX_*` environment variables, and unconditional injection into third-party App Store apps) that standard jailbreak detectors trivially identify.

**RootHide mode** adds an explicit, opt-in jailbreak layout and runtime model to Liter8 aligned with upstream RootHide (`roothide/libroothide`, `roothide/Procursus-roothide`, `roothide/ellekit`, `roothide/Sileo-roothide`):
- Moves the entire jailbreak root into a cryptographically randomized, XOR-checksummed directory at `/private/var/containers/Bundle/Application/.jbroot-<16-UPPERCASE-HEX>`.
- Strictly prohibits `/var/jb`, `/private/var/jb`, `/Applications/Sileo.app`, and `/tmp/bin` symlinks in RootHide mode.
- Adds per-app `CFBundleIdentifier` / `.app` blacklisting in PID 1 `lhook` with full environment stripping on denied/blacklisted processes and self-cleanup of injection environment variables in allowed processes.
- Preserves **100% zero regression** for existing rootless (`/var/jb`) mode, `--with-sep`, domestic software passcode (`l8localauth`), `l8reboot` userspace reboot, `ddiwatch`, and Dropbear SSH recovery.

---

## 2. Goals, Non-Goals, & Anti-Goals

### Goals
1. **Explicit opt-in CLI mode:** `--jb-mode <rootless|roothide>` (default `rootless`) scoped strictly to the 6 device/bootstrap `fw` subcommands (`bootstrap`, `provision`, `finalize`, `setup-shell`, `setup-debugger`, `userspace-reboot`), scrubbed from inherited shell env in Swift before propagation via `LITER8_JB_MODE`.
2. **Upstream-compatible randomized `.jbroot-<16-UPPERCASE-HEX>`:** Exact 24-byte directory name with upstream `libroothide` 64-bit XOR checksum (`(uint8_t)val == XOR(bytes 1..7)`, `val != 0`), real root-owned directory (no symlinks), fail-closed mixed-mode guards refusing `/var/jb` + `.jbroot-*` coexistence or multiple `.jbroot-*` directories.
3. **Shared C runtime discovery (`device/common/l8_jbroot.h`):** Single header-only, Foundation-free, PPL-safe C implementation shared across PID 1 `lhook`, `lhookctl`, `systemhook_icon`, `sbextissue`, `l8boot`, `l8reboot`, `ddiwatch`, `l8sepbag`, and all 7 `TweakInject` shims (`dladdr`-based self-discovery for sandboxed shims; validated directory scan for root System daemons).
4. **Per-app blacklisting & detection hygiene in `lhook`:** Pure-C `CFBundleIdentifier` extraction (XML + `bplist00` `Info.plist`) and `<jbroot>/etc/roothide.blacklist` matching in PID 1 `lhook`, managed via `lhookctl blacklist <list|add|remove|check>`, stripping `DYLD_INSERT_LIBRARIES`, `LITER8_SANDBOX_*`, `__LHOOK_ROOT`, `_SafeMode`, and `_MSSafeMode` on denied/blacklisted spawns, and self-unsetting internal injection env vars in `lhook_init()` before `main()`.
5. **Hash-pinned RootHide bootstrap & ecosystem packaging:** Primary-source SHA-256 pinned `Procursus-roothide 1900` bootstrap (`73beee2f...`), `roothide/ellekit 1.2-3` (`741d3ffd...` in `device/ellekit-roothide.pin`), `roothide/Sileo 2.5.1-14` (`ba1e5c2f...` re-signed with Liter8's 8-entitlement profile, `get-task-allow` stripped, installed in `<jbroot>/Applications/Sileo.app`), and `libkrw0-dummy.deb` (`2e005441...`).
6. **`@loader_path/.jbroot` resolution without `dyldhook` or kernel R/W:** Host-side (`device/roothide_fixlinks.py`) and on-device dpkg post-invoke (`device/tweaksign/roothide-fixlinks.sh`) symlink normalization + `.jbroot` link synthesis in every Mach-O directory inside `<jbroot>`.
7. **Full cross-feature parity:** `--with-sep`, domestic software passcode (`l8localauth`/`l8acmuc`), `l8reboot` / `fw userspace-reboot`, `ddiwatch`, `setup-shell`, `setup-debugger`, and Dropbear SSH recovery all work cleanly in both `rootless` and `roothide` modes.
8. **Comprehensive host-verified test coverage:** Swift unit tests, host-compiled C unit tests (macOS clang + iPhoneOS SDK cross-compile checks), Python workflow/guard/symlink/userspace-reboot tests, and CLI scope assertions.

### Non-Goals
- **No kernel R/W `dyldhook`, `jbserver`, `hookd`, or `unsandbox()`:** Liter8 is a static-patch tethered/semi-tethered workflow without runtime `tfp0` in default normal boot (`--tfp0` is opt-in and combinable with `--with-sep` as `boot-sep-tfp0`; A12 `22H390` is resolver-verified but hardware runtime unverified). Physical `.jbroot` symlinks + `lhook` Seatbelt extensions solve `@loader_path/.jbroot` cleanly without kernel R/W.
- **No runtime C text-hooking daemon hooks (`roothidehooks` `cfprefsd.x`/`lsd.x`/`springboard.x` via `MSHookFunction`):** These require runtime `__TEXT` page modification, which faults with `CODESIGNING / Invalid Page` on A12 `22H390` (PPL without `kernel-codesign-invalid`). Future pure-data ObjC daemon hiding hooks are out of scope for this milestone.
- **No dual-container `/var` relocation to `AppGroup` in v1:** Keeping `<jbroot>/var` inside `/private/var/containers/Bundle/Application/.jbroot-<16HEX>` lets a single pair of `lhook` Seatbelt extensions (`com.apple.app-sandbox.read` + `com.apple.sandbox.executable`) cover the entire `<jbroot>` tree, simplifies SSHRD provisioning and `finalize.sh`, and avoids an extra AppGroup container surface. (Can be added later if a specific sandboxed app needs writable `<jbroot>/var`.)
- **No hardware validation claims:** No device-mutating commands are run; on-device RootHide execution is explicitly labeled **hardware-unverified**.
- **No committing 20MB+ upstream tarballs/debs to git:** Upstream RootHide tarballs/debs are downloaded on-demand and strictly verified by pinned SHA-256 in `fetch_payloads.sh` / `install_bootstrap.sh` / `device_provision.py`.

### Anti-Goals
- **Never** make RootHide default-on or change default `fw bootstrap`/`provision`/`finalize`/`userspace-reboot` behavior.
- **Never** create `/var/jb`, `/private/var/jb`, `/Applications/Sileo.app`, or `/tmp/bin` symlinks in RootHide mode.
- **Never** link CoreFoundation/Foundation into PID 1 `/usr/lib/lhook` or `l8acmuc`.
- **Never** relax `DeviceWorkflowRegistry` `.experimental`/`--board` checks, rootfs/launchd/Setup guards, or `lhook` `kHardDeny` / session-UUID checks.
- **Never** break existing rootless `/var/jb` paths or test assertions.

---

## 3. Approaches Considered

### Approach A: Port Upstream `Dopamine2-roothide` (`dyldhook` + `jbserver` + `hookd` + `unsandbox()`)
- **How it works:** Replace Liter8's `lhook` with Dopamine2's kernel-R/W `launchdhook`, `dyldhook` Mach check-in, virtual `/usr/lib/systemhook-<16HEX>.dylib` via kernel `unsandbox()`, and `hookd` for code patching.
- **Trade-offs:** Provides full upstream `roothidehooks` (`cfprefsd`/`lsd`/`SpringBoard` XPC hiding) and dynamic `@loader_path/.jbroot` without disk symlinks. **However**, it fundamentally conflicts with Liter8's architecture: Liter8 has no runtime kernel R/W in default normal boot (`--tfp0` is opt-in and now combinable with `--with-sep` as `boot-sep-tfp0`; A12 `22H390` is resolver-verified but hardware runtime unverified), and `roothidehooks`/`hookd` crash under A12 `22H390` PPL (`CODESIGNING / Invalid Page`).
- **Verdict:** Rejected.

### Approach B: Compile-Time Static `.jbroot-<16HEX>` Baked Into System Binaries
- **How it works:** Generate `jbrand` on Mac during `fw provision` and compile `/usr/lib/lhook`, `l8boot`, `l8reboot`, `ddiwatch`, and all shims with `-DL8_JBROOT="/private/var/containers/Bundle/Application/.jbroot-<16HEX>"`.
- **Trade-offs:** Eliminates runtime discovery. **However**, it breaks separation between `fw bootstrap` and `fw provision`, forces re-compiling System binaries and a full DFU cycle if `.jbroot` is ever re-randomized, embeds the secret `jbrand` plaintext inside sealed System-volume Mach-O binaries (`/usr/lib/lhook`, `/usr/local/bin/l8boot`), and prevents a single universal `lhook`/`l8boot`/`l8reboot` build from supporting both modes.
- **Verdict:** Rejected.

### Approach C (Chosen): Dynamic Checksummed `.jbroot` Discovery + Physical `.jbroot` Symlinks + Pure-C `lhook` Blacklist
- **How it works:**
  1. `fw bootstrap --jb-mode roothide` generates (or idempotently reuses) `/mnt2/containers/Bundle/Application/.jbroot-<16-UPPERCASE-HEX>` passing the exact upstream XOR checksum, extracts the pinned `Procursus-roothide 1900` bootstrap root-relative into it, and runs `roothide_fixlinks.py` to normalize absolute symlinks and synthesize `.jbroot` links in all Mach-O directories.
  2. A single shared header `device/common/l8_jbroot.h` provides:
     - `l8_jbroot_discover()` for root System binaries (`lhook` in PID 1, `l8boot`, `l8reboot`, `lhookctl`, `ddiwatch`, `sbextissue`, `l8sepbag`): discovers either `/private/var/jb` (rootless) or the unique validated `.jbroot-<16HEX>` (roothide), failing closed on ambiguity or mixed-mode conflict.
     - `l8_jbroot_from_dso()` for sandboxed `TweakInject` dylibs (`dladdr()` on self -> strip `/usr/lib/TweakInject/<name>.dylib`): zero directory scans, zero env vars, 100% sandbox-safe.
  3. PID 1 `lhook` caches `<jbroot>` once Data mounts, enforces `kHardDeny` + `<jbroot>/etc/lhook.deny` + `<jbroot>/etc/roothide.blacklist` (pure-C XML + `bplist00` `CFBundleIdentifier` reader + `.app` basename/path matching), strips all injection env vars on denied/blacklisted spawns, issues `com.apple.app-sandbox.read` + `com.apple.sandbox.executable` tokens on `<jbroot>` plus transient `__LHOOK_ROOT` for allowed spawns, and `lhook_init()` immediately `unsetenv`s `LITER8_SANDBOX_READ_TOKEN`, `LITER8_SANDBOX_EXEC_TOKEN`, `__LHOOK_ROOT`, and its own `DYLD_INSERT_LIBRARIES` entries before `dlopen(TweakLoader.dylib)` and `main()`.
  4. On-device `dpkg` post-invoke hook runs both `roothide-fixlinks.sh` (creating `.jbroot` symlinks for newly installed `iphoneos-arm64e` tweaks/bundles and fixing absolute symlinks) and `tweaksign.sh` (re-signing `flags=0x0 -> 0x2`).
- **Trade-offs:** Zero kernel R/W dependency, 100% PPL-safe on A12 `22H390` and TXM-safe on A13 iOS 27, zero secret `jbrand` baked into System binaries, zero `/var/jb` or `/tmp/bin` leaks, and 100% zero-regression for rootless mode. (Does not yet include daemon XPC hiding hooks for `lsd`/`cfprefsd`/`SpringBoard`, which is clearly documented as a future pure-data enhancement.)
- **Verdict:** **Selected.**

---

## 4. Detailed Architecture & Component Specifications

### 4.1 Swift CLI & Workflow Context (`Sources/Liter8CLI/`, `Sources/Liter8Core/`)

1. **`JailbreakMode` enum** (in `Sources/Liter8CLI/FirmwareCommands.swift` or `Sources/Liter8Core/Firmware/JailbreakMode.swift` — put core enum + `jbrand` helpers in `Sources/Liter8Core/Firmware/JailbreakMode.swift` so `Liter8CoreTests` can unit-test it directly, and add `ExpressibleByArgument` conformance in `Sources/Liter8CLI/FirmwareCommands.swift`):
   - Cases: `rootless` (rawValue `"rootless"`), `roothide` (rawValue `"roothide"`).
   - Default: `.rootless`.
2. **CLI Flag Scoping (`Sources/Liter8CLI/FirmwareCommands.swift`):**
   - Add `@Option(name: .customLong("jb-mode"), help: "Jailbreak root layout: 'rootless' (/var/jb, default) or 'roothide' (randomized .jbroot-<16HEX>).") var jbMode: JailbreakMode = .rootless` ONLY to:
     - `Bootstrap` (`fw bootstrap`)
     - `Provision` (`fw provision`)
     - `Finalize` (`fw finalize`)
     - `SetupShell` (`fw setup-shell`)
     - `SetupDebugger` (`fw setup-debugger`)
     - `UserspaceReboot` (`fw userspace-reboot`)
   - Do **not** add `--jb-mode` to `Prepare`, `MakeCFW`, `RestoreCFW`, `GetRD`, `BootRD`, `GetBoot`, `Boot`, `PrepareRootfs`, `UnmountRootfs`, `CaptureTicket`, or non-`fw` commands.
3. **Environment Scrubbing & Propagation (`Sources/Liter8CLI/FirmwareScriptRunner.swift` & `FirmwareWorkflowRunner.swift`):**
   - Pass `jbMode: JailbreakMode = .rootless` through `FirmwareWorkflowRunner.runPreparedAction(...)` and `FirmwareScriptRunner.run(...)`.
   - In `FirmwareScriptRunner.swift`: ALWAYS scrub inherited `LITER8_JB_MODE` from parent process environment, and set `environment["LITER8_JB_MODE"] = jbMode.rawValue` explicitly for the 6 device/bootstrap actions (unset for all other actions).

### 4.2 Shared C Header: `device/common/l8_jbroot.h`

Pure C99/POSIX header (include guards `L8_JBROOT_H`, `static inline` functions, zero ObjC/Foundation dependencies, clean under `-Wall -Wextra -Werror`).

**Compile-time test-override macros (preserving 100% compatibility with existing host test harnesses):**
- `L8_JBROOT_VAR_JB_PATH` (default `"/private/var/jb"`)
- `L8_JBROOT_APPS_DIR` (default `"/private/var/containers/Bundle/Application"`)
- `L8_JBROOT_ENV_ROOT` (`"__LHOOK_ROOT"`) — transient internal env var passed by PID 1 `lhook` to injected children only, validated and immediately `unsetenv`'d in child constructor.

**Public API:**
```c
#define L8_JBROOT_PREFIX      ".jbroot-"
#define L8_JBROOT_PREFIX_LEN  8
#define L8_JBROOT_HEX_LEN     16
#define L8_JBROOT_NAME_LEN    24  /* ".jbroot-" + 16 uppercase hex */
#define L8_JBROOT_PATH_MAX    256

static inline uint8_t l8_jbrand_checksum(uint64_t val);
static inline int     l8_jbrand_is_valid(uint64_t val);
static inline int     l8_jbroot_is_valid_name(const char *name, uint64_t *out_jbrand);
static inline int     l8_jbroot_is_valid_path(const char *path, int *out_is_roothide);
static inline int     l8_jbroot_discover(char *out_buf, size_t out_size, int *out_is_roothide);
static inline int     l8_jbroot_from_dso(const void *addr_in_image, char *out_buf, size_t out_size, int *out_is_roothide);
static inline int     l8_jbroot_join(char *out_buf, size_t out_size, const char *jbroot, const char *rel_path);
```

**Exact invariants:**
- `l8_jbrand_checksum(val)`: `(uint8_t)(((val >> 8) ^ (val >> 16) ^ (val >> 24) ^ (val >> 32) ^ (val >> 40) ^ (val >> 48) ^ (val >> 56)) & 0xFF)`.
- `l8_jbrand_is_valid(val)`: `val != 0 && (uint8_t)(val & 0xFF) == l8_jbrand_checksum(val)`.
- `l8_jbroot_is_valid_name(name, out_jbrand)`:
  - Rejects `NULL` or length != 24.
  - Checks `memcmp(name, ".jbroot-", 8) == 0`.
  - Checks every char `name[8..23]` is uppercase ASCII hex (`'0'..'9'` or `'A'..'F'` — rejects lowercase `'a'..'f'`).
  - Parses 64-bit `val` and requires `l8_jbrand_is_valid(val)`.
- `l8_jbroot_discover(out_buf, out_size, out_is_roothide)`:
  - Checks `lstat(L8_JBROOT_VAR_JB_PATH, &st)` -> `has_rootless = (rc == 0 && S_ISDIR(st.st_mode))` (rejects symlinks via `lstat`).
  - Scans `L8_JBROOT_APPS_DIR` with `opendir`/`readdir`: counts entries where `l8_jbroot_is_valid_name(ent->d_name, NULL)` is true AND `lstat("<apps_dir>/<name>", &st) == 0 && S_ISDIR(st.st_mode)` (and `st.st_uid == 0` unless `L8_JBROOT_SKIP_UID_CHECK` is defined for unprivileged macOS host unit tests!).
  - **Fail closed on conflict:** if `(has_rootless && roothide_count > 0)` OR `roothide_count > 1` -> sets `errno = EEXIST`, returns `-1`.
  - If `roothide_count == 1`: writes `<apps_dir>/<matched_name>`, `*out_is_roothide = 1`, returns `0`.
  - If `has_rootless`: writes `L8_JBROOT_VAR_JB_PATH`, `*out_is_roothide = 0`, returns `0`.
  - Otherwise: sets `errno = ENOENT`, returns `-1`.
- `l8_jbroot_is_valid_path(path, out_is_roothide)`:
  - Accepts exact `"/var/jb"`, `"/private/var/jb"`, or `L8_JBROOT_VAR_JB_PATH` (`*out_is_roothide = 0`).
  - Or accepts `<L8_JBROOT_APPS_DIR>/<name>` (or `"/var/containers/Bundle/Application/<name>"`) where `l8_jbroot_is_valid_name(name, NULL)` is true and no trailing `/` or `..` (`*out_is_roothide = 1`).
  - Rejects everything else (returns `0`).
- `l8_jbroot_from_dso(addr_in_image, out_buf, out_size, out_is_roothide)`:
  - Uses `dladdr(addr_in_image, &info)`.
  - Finds `"/usr/lib/TweakInject/"` or `"/usr/lib/ellekit/"` or `"/usr/lib/"` in `info.dli_fname`, slices prefix `<jbroot>`, and validates with `l8_jbroot_is_valid_path()`.
- `l8_jbroot_join(out_buf, out_size, jbroot, rel_path)`:
  - Rejects `rel_path` containing `".."` path components, joins cleanly without double slashes, checks `out_size` bounds (`ENAMETOOLONG` on overflow).

### 4.3 Pure-C App Blacklist & `Info.plist` Reader (`device/launchdhook/lhook_blacklist.h`)

Pure C99 header (no Foundation/CoreFoundation, safe inside PID 1 `launchd` and host-testable on macOS!).

1. **Bundle path extraction (`lhook_extract_app_bundle(const char *exec_path, char *bundle_out, size_t bundle_size, char *app_name_out, size_t app_name_size)`):**
   - Recognizes paths starting with `/var/containers/Bundle/Application/` or `/private/var/containers/Bundle/Application/` (overridable via `LHOOK_APPS_PREFIX` in host tests).
   - Verifies the next path segment is a **36-character UUID** (`8-4-4-4-12` hex + hyphens, automatically excluding 24-character `.jbroot-<16HEX>`!).
   - Locates the `<Name>.app` component right after the UUID directory (covering both `<Name>.app/<Binary>` and `<Name>.app/PlugIns/<Ext>.appex/<Binary>`).
2. **Pure-C `CFBundleIdentifier` parser (`lhook_read_bundle_id(const char *bundle_path, char *id_out, size_t id_size)`):**
   - Opens `<bundle_path>/Info.plist` with `O_RDONLY | O_NOFOLLOW`, bounded read (max `256 KB`).
   - Detects format:
     - **Binary plist (`"bplist00"` magic):** Bounded pure-C `bplist00` parser: reads 32-byte trailer (`offset_int_size`, `object_ref_size`, `num_objects`, `top_object`, `offset_table_offset`), validates bounds/overflows, inspects root dict (`0xD_`), scans keys for ASCII string `"CFBundleIdentifier"`, and extracts the corresponding ASCII/UTF-16BE string value into `id_out`.
     - **XML plist (`"<?xml"` or `"<plist"`):** Bounded tag scan for `<key>CFBundleIdentifier</key>` followed by optional whitespace and `<string>...</string>`, extracting the trimmed identifier.
   - Returns `0` on success, `-1` on malformed/oversized/missing (fail-safe: never crashes PID 1).
3. **Blacklist file (`<jbroot>/etc/roothide.blacklist`):**
   - Root-owned regular file (`lstat`, `S_ISREG`, `st_uid == 0` unless test override, `!(st_mode & (S_IWGRP | S_IWOTH))`, max `64 KB`).
   - Line-based UTF-8 text: blank lines and `#` comments ignored; each entry is either:
     - A `CFBundleIdentifier` (e.g. `com.example.bank`) — matched against `lhook_read_bundle_id()`, OR
     - An `.app` basename (ending in `.app`, e.g. `MyBank.app`) — matched against `app_name_out`, OR
     - An exact executable path (starting with `/`) — matched via `strcmp(exec_path, entry)`.
   - Cached by `st_mtimespec` + `st_size` + `st_ino` with thread-safe lock so PID 1 doesn't re-read the file on every `posix_spawn`.

### 4.4 PID 1 `lhook`, `lhook_session.h`, `lhookctl`, `systemhook_icon`, `sbextissue`

1. **`device/launchdhook/lhook_session.h`:**
   - Adds `lhook_session_enabled_at(const char *enable_path)` and `lhook_session_write_at(const char *enable_path)` (atomic temp + rename with `0644`).
   - Existing `lhook_session_enabled(void)` remains inline wrapper calling `lhook_session_enabled_at(LHOOK_ENABLE_PATH)` so existing host tests (`Tests/lhook-session-tests.py`) compile and pass unmodified.
2. **`device/launchdhook/lhook.c`:**
   - **PID 1 dynamic root cache:** `lhook_get_jbroot(char *out, size_t sz, int *is_roothide)` calls `l8_jbroot_discover()` and caches once resolved (retries while `ENOENT` in early boot before Data mounts; fails closed on conflict).
   - **Paths derived from `<jbroot>`:**
     - Loader: `<jbroot>/usr/lib/TweakLoader.dylib`
     - Enable session marker: `<jbroot>/.lhook_enabled`
     - Debug marker: `<jbroot>/.lhook_debug`
     - Log file: `<jbroot>/tmp/lhook.log`
     - Basename deny file: `<jbroot>/etc/lhook.deny`
     - App blacklist file: `<jbroot>/etc/roothide.blacklist`
     - Seatbelt grant root: `<jbroot>` (both `com.apple.app-sandbox.read` and `com.apple.sandbox.executable`).
   - **Spawn decision (`posix_spawn` / `posix_spawnp`):**
     - `kHardDeny` (12 boot/SSH/signing/trust daemons) ALWAYS wins first — never weakened!
     - Checks `lhook.deny` (basename) AND `lhook_is_blacklisted(path, jbroot)` (bundle ID / `.app` / exact path).
     - **If denied OR blacklisted OR injection disabled:** strips `/usr/lib/lhook` and `/usr/lib/systemhook.dylib` from `DYLD_INSERT_LIBRARIES`, strips `LITER8_SANDBOX_READ_TOKEN`, `LITER8_SANDBOX_EXEC_TOKEN`, `__LHOOK_ROOT`, `_SafeMode`, `_MSSafeMode`, and issues ZERO sandbox tokens.
     - **If allowed and enabled:** prepends `/usr/lib/lhook` (or `/usr/lib/systemhook.dylib` for `iconservicesagent`), sets `LITER8_SANDBOX_READ_TOKEN`, `LITER8_SANDBOX_EXEC_TOKEN`, and `__LHOOK_ROOT=<jbroot>`.
   - **Child constructor (`lhook_init()`):**
     - Reads `__LHOOK_ROOT` (validates via `l8_jbroot_is_valid_path()`; falls back to `l8_jbroot_discover()` if unset).
     - Consumes `LITER8_SANDBOX_READ_TOKEN` and `LITER8_SANDBOX_EXEC_TOKEN`.
     - **Self-cleanup BEFORE `dlopen(TweakLoader.dylib)`:** calls `unsetenv("LITER8_SANDBOX_READ_TOKEN")`, `unsetenv("LITER8_SANDBOX_EXEC_TOKEN")`, `unsetenv("__LHOOK_ROOT")`, and removes `/usr/lib/lhook` (and `/usr/lib/systemhook.dylib`) from `DYLD_INSERT_LIBRARIES` (unsetting `DYLD_INSERT_LIBRARIES` if empty).
     - Verifies `lhook_session_enabled_at("<jbroot>/.lhook_enabled")`, then `dlopen("<jbroot>/usr/lib/TweakLoader.dylib", RTLD_NOW | RTLD_GLOBAL)`.
   - **`device/launchdhook/build.sh`:** Updates the string-presence build gate (`L58`) to verify `"/usr/lib/TweakLoader.dylib"` (since the root prefix is now dynamic rather than hardcoded `/var/jb`, while still verifying the loader suffix and `__interpose`, `arm64 + arm64e`, `flags=0x2`, zero entitlements!).
3. **`device/launchdhook/systemhook_icon.c` & `sbextissue.c`:**
   - `sbextissue.c` discovers `<jbroot>` via `l8_jbroot_discover()` and issues `com.apple.app-sandbox.read` for `<jbroot>` into `/private/var/tmp/sbext.token`.
   - `systemhook_icon.c` reads & unsets `__LHOOK_ROOT` (falling back to `l8_jbroot_discover()` / `/private/var/jb`), consumes `/private/var/tmp/sbext.token`, and verifies `open(<jbroot>, O_RDONLY)`.
4. **`device/launchdhook/lhookctl.c`:**
   - Resolves `<jbroot>` via `l8_jbroot_discover()` (honoring `-DLHOOK_ENABLE_PATH` in host tests!).
   - Existing commands (`enable`, `disable`, `status`) operate on `<jbroot>/.lhook_enabled` and report active mode (`rootless` or `roothide`) + `<jbroot>` in `status`.
   - **New subcommand `lhookctl blacklist <list|add|remove|check> [entry]`:**
     - Atomically manages `<jbroot>/etc/roothide.blacklist` (`0644`, `O_NOFOLLOW`, rejecting control chars/newlines/whitespace).
     - `list`: prints active entries.
     - `add <entry>`: adds `<entry>` idempotently (no duplicates).
     - `remove <entry>`: removes `<entry>` idempotently.
     - `check <entry>`: exits `0` if blacklisted, `1` if not.

### 4.5 Boot Helper (`l8boot`), Userspace Reboot (`l8reboot`), `ddiwatch`, & TweakInject Shims

1. **`device/boothelper/l8boot.c`:**
   - Resolves `<jbroot>` and `is_roothide` via `l8_jbroot_discover()` (unless test `-D` overrides are set).
   - `l8boot links`:
     - When `is_roothide == 0` (rootless): exact existing behavior (`/tmp/bin -> <jbroot>/usr/bin`, `/tmp/usr/bin -> <jbroot>/usr/sbin`).
     - When `is_roothide == 1` (roothide): **does NOT create `/tmp/bin` or `/tmp/usr/bin` symlinks** (and removes any existing symlink at `/tmp/bin` or `/tmp/usr/bin` so `.jbroot-<16HEX>` is never exposed in `/tmp`!). Logs clearly to stderr/jbboot.log.
   - `l8boot auto`: resolves `.lhook_autoenable`, `.lhook_enabled`, `.liter8-sep-ctkd`, `.liter8-real-activate`, `.liter8-icloud`, `.liter8-localauth` under `<jbroot>`!
2. **`device/reboot/l8reboot.c`:**
   - Resolves `<jbroot>/.lhook_enabled` via `l8_jbroot_discover()` (unless `-DLHOOK_ENABLE_PATH` is defined by host tests).
   - If `l8_jbroot_discover()` fails with `EEXIST` (mixed-mode conflict), fails closed and refuses `reboot3(RB2_USERREBOOT)`! If `ENOENT` (no jbroot installed), proceeds cleanly as stock.
3. **`device/ddiwatch/ddiwatch.c`:**
   - Uses `l8_jbroot_discover()` to format `<jbroot>/usr/bin/launchctl` dynamically (with strict path validation before `exec`/`system`).
4. **All 7 `TweakInject` Shims + `l8sepbag`:**
   - `device/sepctkd/{l8ctkd.m, l8sepbag.c, build.sh}`
   - `device/realactfix/{l8act.m, build.sh}`
   - `device/icloudfix/{l8icloud.m, build.sh}`
   - `device/cdpfix/{l8cdp.m, build.sh}`
   - `device/localauthfix/{l8_hooking.h, build.sh}`
   - `device/personafix/{l8persona.m, build.sh}`
   - `device/acmucfix/{l8acmuc.m, build.sh}`
   - Each shim resolves its marker/bag path via `l8_jbroot_from_dso()` (cached once via `dispatch_once` or C11 atomic / static init in `l8acmuc` which avoids Foundation!), preserving existing `-DL8*_MARKER_PATH` test overrides!
   - Each `build.sh` checks `LITER8_JB_MODE`: when `roothide`, compiles with `-install_name @rpath/<name>.dylib`; when `rootless` (default), keeps `-install_name /var/jb/usr/lib/TweakInject/<name>.dylib` unchanged!

### 4.6 Symlink Normalization & `.jbroot` Link Synthesis (`device/roothide_fixlinks.py` & `device/tweaksign/roothide-fixlinks.sh`)

1. **Host helper (`device/roothide_fixlinks.py`):**
   - Pure Python 3 standard library CLI (`python3 device/roothide_fixlinks.py <jbroot_dir> [--check]`).
   - Validates `<jbroot_dir>` basename passes `is_jbroot_name` (unless `--allow-staging-name` is passed for staging dirs).
   - **Pass 1 (Absolute -> Relative Symlinks):** Walks `<jbroot_dir>` (without following symlinks); for any symlink whose target starts with `/usr/`, `/bin/`, `/sbin/`, `/etc/`, `/Library/`, `/Applications/`, `/var/`, `/System/Library/PreferenceBundles/` (Wait: NOT `/System/...`, only targets that exist or belong inside `<jbroot>` — specifically prefixes `/usr/`, `/bin/`, `/sbin/`, `/etc/`, `/Library/`, `/Applications/`, `/var/` where `<jbroot_dir>/<target_stripped>` exists or is under `<jbroot_dir>`), rewrites it to the exact `os.path.relpath(<jbroot_dir>/<target_stripped>, link_parent)`. Rejects any symlink escaping `<jbroot_dir>`.
   - **Pass 2 (`.jbroot` Link Synthesis):** Ensures `<jbroot_dir>/.jbroot -> .` exists, and for every directory inside `<jbroot_dir>` containing a Mach-O file (detected by 4-byte Mach-O magic `FEEDFACF`, `CFFAEDFE`, `CAFEBABE`, `BEBAFECA`) OR known runtime dirs (`bin`, `usr/bin`, `usr/sbin`, `usr/lib`, `usr/lib/ellekit`, `usr/lib/TweakInject`, `usr/libexec`, `Applications/Sileo.app`), ensures `<dir>/.jbroot` is a relative symlink to `<jbroot_dir>/.jbroot` (e.g., `../../.jbroot` for `usr/lib`, `../../../.jbroot` for `usr/lib/ellekit`).
   - `--check` mode exits `0` iff zero dangling/unconverted internal absolute symlinks and zero missing `.jbroot` symlinks remain; exits non-zero listing every defect.
2. **On-device dpkg post-invoke hook (`device/tweaksign/roothide-fixlinks.sh`):**
   - POSIX `/bin/sh` script installed at `<jbroot>/usr/libexec/liter8/roothide-fixlinks` and wired via `<jbroot>/etc/dpkg/dpkg.cfg.d/liter8-roothide-fixlinks` (`post-invoke=<jbroot>/usr/libexec/liter8/roothide-fixlinks`) right before `tweaksign`!
   - Derives `JBROOT` from its own path (`$0` stripping `/usr/libexec/liter8/roothide-fixlinks`), validates `is_jbroot_name`, fixes any new absolute symlinks in `usr/lib`, `usr/lib/ellekit`, `usr/lib/TweakInject`, `Library/PreferenceBundles`, `Applications`, and synthesizes `.jbroot` symlinks in any subdirectory containing `.dylib` or Mach-O binaries.
3. **`device/tweaksign/tweaksign.sh`:**
   - Updated so it resolves `JBROOT` dynamically from `$0` (falling back to `/var/jb` when installed under `/var/jb`), keeping rootless behavior 100% identical while working seamlessly under `<jbroot>/usr/libexec/liter8/tweaksign`!
   - When running inside a RootHide `<jbroot>` (i.e. `JBROOT != /var/jb`), `tweaksign.sh` additionally scans `<jbroot>/usr/lib/ellekit`, `<jbroot>/usr/lib/libellekit.dylib`, and `<jbroot>/Library/PreferenceBundles` (alongside `<jbroot>/usr/lib/TweakInject`) and re-signs any `flags=0x0` Mach-O with `ldid -S -Cadhoc` (`flags=0x2`), preserving identifiers and entitlements. This ensures `ellekit_1.2-3` (which ships `flags=0x0` upstream) and RootHide PreferenceBundles always carry `flags=0x2` after `dpkg -i`.

### 4.7 Pinned Upstream RootHide Payloads & Host/Device Scripts

1. **Pinned Upstream Digests (100% primary-source verified in `ROOTHIDE_BOOTSTRAP_AND_PACKAGING.md`):**
   - `ROOTHIDE_BOOTSTRAP_URL = "https://roothide.github.io/procursus/bootstraps/1900/bootstrap.tar.zst"`
   - `ROOTHIDE_BOOTSTRAP_SHA256 = "73beee2f377199b522dc5cb201c913119bd80be8aa481d8a7cb1ef4d5b417eb6"` (`20,760,617` B, `6,597` entries, `8` setuids, `launchctl 1:1.2.0` included)
   - `device/ellekit-roothide.pin`:
     - `ELLEKIT_URL = "https://roothide.github.io/debfiles/ellekit_1.2-3_iphoneos-arm64e.deb"`
     - `ELLEKIT_SHA256 = "741d3ffd332290c12b06a28f12e79443132203876d5539c7dd92ad18ab6a14d3"` (`127,496` B)
     - `ELLEKIT_FILES = ("usr/lib/ellekit/libinjector.dylib" "usr/lib/ellekit/MobileSafety.dylib" "usr/lib/libellekit.dylib")`
   - RootHide Sileo (`2.5.1-14`):
     - `ROOTHIDE_SILEO_URL = "https://raw.githubusercontent.com/roothide/Dopamine-roothide/3.x/Application/Dopamine/Resources/sileo.deb"`
     - `ROOTHIDE_SILEO_SHA256 = "ba1e5c2f07e58aadba1acfcff946472de74eb8a7d34fcc79f54101e6c22ff636"` (`3,794,664` B)
     - Re-signed on host with Liter8's 8-entitlement profile (`get-task-allow` stripped, `cd_flags=0x2`, `giveMeRoot` `04755`).
   - `libkrw0-dummy.deb`:
     - `LIBKRW0_DUMMY_URL = "https://raw.githubusercontent.com/roothide/Bootstrap/main/libkrw0-dummy.deb"`
     - `LIBKRW0_DUMMY_SHA256 = "2e0054419a379ba3ca8d42f5769cbdcd1b85e5e753a73cf1204039472e0388b4"` (`844` B)
2. **Python Orchestration (`scripts/device_provision.py` & `scripts/device_userspace_reboot.py`):**
   - `device_provision.py`:
     - Reads `jb_mode = os.environ.get("LITER8_JB_MODE", "rootless")`; fails closed on any value other than `"rootless"` or `"roothide"`.
     - In `rootless` mode: preserves exact `BOOTSTRAP_SHA256` verification of `device/bootstrap_1900.tar.zst` unchanged.
     - In `roothide` mode: verifies `bootstrap_roothide_1900.tar.zst` against `ROOTHIDE_BOOTSTRAP_SHA256` if present (or downloads/stages it in `install_bootstrap.sh` / `fetch_payloads.sh` with strict SHA-256 verification), forwards `LITER8_JB_MODE=roothide` to all device scripts.
   - `device_userspace_reboot.py`:
     - Reads `jb_mode = os.environ.get("LITER8_JB_MODE", "rootless")`; fails closed on invalid values.
     - In `rootless` mode: exact existing `/var/jb/usr/bin/l8reboot` and `/var/jb/.lhook_autoenable` commands (100% compatible with `Tests/userspace-reboot-tests.py`!).
     - In `roothide` mode: runs an SSH discovery probe that verifies `/var/jb` is ABSENT and exactly ONE valid `.jbroot-<16HEX>` (passing XOR checksum, non-symlink dir, root-owned) exists under `/var/containers/Bundle/Application/`, failing closed otherwise; then verifies `<jbroot>/usr/bin/l8reboot` and `<jbroot>/.lhook_autoenable`!
3. **Device Scripts (`device/install_bootstrap.sh`, `device/fetch_payloads.sh`, `device/sshrd_provision.sh`, `device/finalize.sh`, `device/setup_shell.sh`, `device/setup_debugger.sh`, `device/shell/{profile,zshrc}`, `tools/sshdev`):**
   - **`install_bootstrap.sh`:**
     - Checks `LITER8_JB_MODE` (`rootless` default).
     - Enforces mutual exclusion: refuses `roothide` if `/mnt2/jb` exists; refuses `rootless` if any valid `.jbroot-*` exists under `/mnt2/containers/Bundle/Application/`.
     - In `roothide` mode: downloads (if not cached) & verifies `bootstrap_roothide_1900.tar.zst` against `ROOTHIDE_BOOTSTRAP_SHA256`, reuses existing single validated `.jbroot-<16HEX>` or generates a new CSPRNG XOR-checksummed `.jbroot-<16HEX>` (`0755`, `0:0`), extracts root-relative (`./`), verifies `6,597` entries & `8` setuids (fixing the `awk` column bug on the roothide path via Python `tarfile` preflight on host!), runs `roothide_fixlinks.py` on host before repacking `.tar.gz` (so the unpacked tree on device already has relative symlinks and `.jbroot` links!), and creates `<jbroot>/.installed_usbl8r` and `<jbroot>/.thebootstrapped` (value `5`).
   - **`fetch_payloads.sh`:**
     - In `roothide` mode: uses `device/ellekit-roothide.pin`, fetches & re-signs `ellekit_1.2-3` (`arm64+arm64e`, `flags=0x2`), fetches `libkrw0-dummy.deb`, fetches & re-signs `roothide` `Sileo 2.5.1-14` (**skipping** the rootless `/var/jb/.installed_xina15` binary patch since `Sileo 2.5.1-14` natively uses `.procursus_strapped` and `jbroot()`, verifying `@loader_path/.jbroot/usr/lib/libroothide.dylib` linkage, stripping `get-task-allow` and re-signing with Liter8's 8-entitlement profile, `flags=0x2`, `giveMeRoot` `04755`, staging BOTH `sileo-roothide.deb` and the re-signed `Sileo.app`), skips fetching rootless `iphoneos-arm64` `uicache27` / `debugserver-16` / `trollstorehelper27` `.deb`s, builds TweakInject shims with `LITER8_JB_MODE=roothide` (`@rpath/<name>.dylib`), and stages into `payload-roothide/` (keeping rootless `payload/` completely isolated!).
   - **`sshrd_provision.sh`:**
     - In `roothide` mode: discovers & validates the unique `/mnt2/containers/Bundle/Application/.jbroot-<16HEX>` (failing closed if `/mnt2/jb` exists or `0`/`>1` `.jbroot-*` exist), installs `lhook.deny`, `lhookctl`, `ellekit`, `TweakLoader.dylib` (relative symlink to `ellekit/libinjector.dylib`!), `TweakInject/*`, `jbboot.sh`, `pfruntimeprobe`, and `Sileo.app` into `<jbroot>/Applications/Sileo.app` (NOT `/mnt1/Applications/Sileo.app`!), **keeps** `Procursus-roothide 1900`'s built-in `uikittools 2.1.8` `uicache` (does NOT overwrite with rootless `uicache27`), ensures `.jbroot` symlinks in `usr/lib/ellekit`, `usr/lib/TweakInject`, and `Applications/Sileo.app`, and verifies everything in `--check`!
   - **`finalize.sh`:**
     - Preserves exact rootless literal lines (`NO_PASSWORD_PROMPT=1 /var/jb/bin/sh /var/jb/prep_bootstrap.sh`, `/var/jb/usr/bin/uicache -a`, `/var/jb/usr/bin/l8reboot`) in the `rootless` branch so existing source-level assertions (`Tests/python-workflow-tests.py`, `Tests/l8reboot-provision-assert.sh`) stay 100% green!
     - In `roothide` mode: discovers unique validated `.jbroot-<16HEX>` (failing if `/var/jb` exists), runs `NO_PASSWORD_PROMPT=1 "$JBROOT/bin/sh" "$JBROOT/prep_bootstrap.sh"`, installs `ellekit_1.2-3`, `libkrw0-dummy.deb`, and `sileo-roothide.deb` via `dpkg -i` (satisfying `essential`'s dependency on `org.coolstar.sileo`), immediately overlays the host-sanitized 8-entitlement `Sileo.app` (`flags=0x2`, `get-task-allow` stripped) onto `<jbroot>/Applications/Sileo.app` with `giveMeRoot` `04755` and runs `apt-mark hold org.coolstar.sileo` so `apt --fix-broken`/`apt upgrade` never overwrites it with upstream `get-task-allow=true`, installs both `roothide-fixlinks` and `tweaksign` dpkg hooks and runs both immediately (creating `usr/lib/ellekit/.jbroot` + relative symlinks and re-signing `ellekit` `0x0 -> 0x2`), verifies `ellekit` via `dpkg-query` + `flags=0x2` + symlink check (instead of `dpkg -V` md5sum), installs `<jbroot>/usr/bin/l8reboot`, creates `<jbroot>/.lhook_autoenable`, arms `--with-sep` markers/keybag inside `<jbroot>`, runs guarded one-time `"$JBROOT/usr/bin/uicache" -a` (for staged System apps in `/Applications/`, using the `mindepth 2 maxdepth 2` container-app guard) AND `"$JBROOT/usr/bin/uicache" -p "$JBROOT/Applications/Sileo.app"` (registering Data-volume Sileo.app), and verifies everything in `--check`!
   - **`setup_shell.sh`, `device/shell/{profile,zshrc}`, `tools/sshdev`, `setup_debugger.sh`:**
     - `profile` and `zshrc` dynamically resolve `JBROOT` (checking `/var/jb` first, then unique `/var/containers/Bundle/Application/.jbroot-*`) so root SSH sessions automatically get `$JBROOT/usr/bin:$JBROOT/usr/sbin:$JBROOT/bin:$JBROOT/sbin` in `PATH` without needing `/tmp/bin` symlinks!
     - `tools/sshdev` exports `PATH` dynamically for both modes.
     - `setup_debugger.sh` in `roothide` mode: resolves `<jbroot>`, requires `roothide-fixlinks` (`fw finalize --jb-mode roothide`) before mutating `apt-get`, installs `debugserver-16` directly from the configured RootHide Procursus APT repository (`apt-get install -y debugserver-16`, never attempting to install rootless `iphoneos-arm64` `.deb`s), runs `roothide-fixlinks`, extracts stock entitlements from `<jbroot>/usr/lib/llvm-16/bin/debugserver`, merges `com.apple.private.{set-exception-port,thread-set-state,cs.debugger}`, re-signs `<jbroot>/usr/lib/llvm-16/bin/debugserver` in place with `ldid -Idebugserver -S -Cadhoc` (preserving `<jbroot>/usr/bin/debugserver-16`), and explicitly skips TrollStore Lite (`com.opa334.trollstorehelper27` has no pinned `iphoneos-arm64e` RootHide package).

---

## 5. Recorded Architectural Rulings (Autonomous `/goal`)

1. **Ruling: Flag name `--jb-mode <rootless|roothide>` (default `rootless`)** — cleaner and more explicit than a boolean `--roothide` flag, maps directly to `LITER8_JB_MODE`, and leaves room for future layout modes without flag proliferation. Cost if wrong: trivial CLI flag rename.
2. **Ruling: Keep `<jbroot>/var` inside `/private/var/containers/Bundle/Application/.jbroot-<16HEX>` (single-container v1)** — avoids dual-container AppGroup complexity and extra Seatbelt grants while keeping 100% of jailbreak state inside the randomized `.jbroot-<16HEX>`. Cost if wrong: can be extended later with an AppGroup symlink migration in `install_bootstrap.sh` + second `lhook` grant.
3. **Ruling: Pure-C `<jbroot>/etc/roothide.blacklist` + pure-C XML/`bplist00` `CFBundleIdentifier` parser in PID 1 `lhook`** — avoids linking CoreFoundation/Foundation into PID 1 `launchd`, keeps PID 1 memory/crash surface minimal, and is 100% host unit-testable. Cost if wrong: `lhookctl` can later add `--sync-plist` to mirror `RootHideConfig.plist` for `RootHideManagerApp`.
4. **Ruling: Transient `__LHOOK_ROOT` env var stripped immediately in `lhook_init()`** — enables sandboxed child processes to locate `<jbroot>` without `opendir("/private/var/containers/Bundle/Application")` or kernel `dyldhook`, while leaving zero jailbreak env vars visible to `main()`. Cost if wrong: none; blacklisted processes never receive it and have it actively stripped.
5. **Ruling: No `/tmp/bin` symlinks in RootHide mode (`l8boot links`)** — prevents leaking the randomized `.jbroot-<16HEX>` path via world-readable `/var/tmp` (flagged by `VarCleanRules.json`). Dropbear SSH recovery uses System `/bin/sh` + dynamic `PATH` in `/var/root/.profile` and `.zshrc`. Cost if wrong: non-login `ssh root@... cmd` in roothide mode needs full path or `tools/sshdev`, which is documented in `docs/ROOTHIDE_MODE.md`.
6. **Ruling (Builder Check Q1): `setup-debugger --jb-mode roothide` installs `debugserver-16` from RootHide APT and skips TrollStore Lite** — avoids installing rootless `iphoneos-arm64` `.deb`s into an `iphoneos-arm64e` RootHide `dpkg` database or creating `/var/jb`. Cost if wrong: once an `iphoneos-arm64e` `trollstorehelper27` package is published and pinned, it can be added cleanly.
7. **Ruling (Builder Check Q2): `dpkg -i sileo-roothide.deb` + overlay 8-entitlement `Sileo.app` + `apt-mark hold org.coolstar.sileo` (no binary patch)** — satisfies `essential`'s dependency cleanly while preventing `apt --fix-broken` from restoring upstream `get-task-allow=true` / `flags=0x0`. Cost if wrong: unholding requires re-signing Sileo after upgrade.
8. **Ruling (Builder Check Q3): Keep Procursus-roothide `uikittools 2.1.8` `uicache`, run both `uicache -a` and `uicache -p <jbroot>/Applications/Sileo.app`** — preserves iOS 27 System-app registration alongside Data-volume `Sileo.app` registration without overwriting `libroothide`-linked `uicache`. Cost if wrong: can swap `uicache` binary if device testing reveals a `uikittools 2.1.8` quirk.
9. **Ruling (Builder Check Q4): Expand `tweaksign.sh` in RootHide mode to re-sign `usr/lib/ellekit`, `usr/lib/libellekit.dylib`, and `Library/PreferenceBundles` `0x0 -> 0x2`, and verify `ellekit` by `dpkg-query` + `flags=0x2`** — prevents upstream `ellekit_1.2-3` (`flags=0x0`) from failing silently in SpringBoard/PPL after `dpkg -i`. Cost if wrong: none; `dpkg -V` md5sum check is intentionally replaced by direct status + signature verification in roothide mode.

---

## 6. Verification & Hardware-Unverified Boundary

- **Host-verified (automated in CI / `make test` / `make integration`):**
  - Swift `JailbreakMode` & `jbrand` checksum/validation tests (`Tests/Liter8CoreTests/`).
  - CLI `--jb-mode` option scoping & `LITER8_JB_MODE` env scrubbing (`Tests/cli_assert.sh`, `Tests/fw-workflow-integration.sh`).
  - Host-compiled C unit tests (`Tests/l8-jbroot-tests.py`, `Tests/lhook-roothide-tests.py`, updated `Tests/l8boot-tests.py`, `Tests/l8reboot-tests.py`, `Tests/lhook-session-tests.py`) + real iPhoneOS SDK cross-compilation of `lhook`, `lhookctl`, `systemhook_icon`, `sbextissue`, `l8boot`, `l8reboot`, `ddiwatch`, and TweakInject shims.
  - Python host tests for `device/roothide_fixlinks.py`, `scripts/device_provision.py`, `scripts/device_userspace_reboot.py`, and `device/sshrd_provision.sh` roothide guards (`Tests/roothide-workflow-tests.py`).
- **Hardware-unverified (explicitly marked in all docs):**
  - On-device `fw bootstrap --jb-mode roothide` + `fw provision --jb-mode roothide` + `fw finalize --jb-mode roothide` on A13 iOS 27 (`n104ap`) and A12 iOS 18.7.12 (`22H390` `d331pap`).
  - Seatbelt extension consumption for `/private/var/containers/Bundle/Application/.jbroot-<16HEX>` inside real sandboxed iOS daemons (`SpringBoard`, `iconservicesagent`, `ctkd`, `mobileactivationd`, `akd`, `accountsd`, `coreauthd`) and App Store apps.
  - `Sileo.app` launch and `uicache -p <jbroot>/Applications/Sileo.app` registration from Data volume.
  - `ellekit_1.2-3` + `libroothide.dylib` `@loader_path/.jbroot` resolution via physical `.jbroot` symlinks on device.
  - `l8reboot` userspace reboot in RootHide mode.
