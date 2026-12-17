# Upstream RootHide Runtime Hooks, Blacklist/Whitelist, `launchdhook`, `systemhook`, `dyld`, & Detection-Hiding

Research report on upstream RootHide runtime architecture and jailbreak-hiding mechanisms, derived directly from primary GitHub sources (`roothide` organization) and evaluated against Liter8's current runtime (`device/launchdhook/`, `device/`) and firmware targets (**A13 iOS 27 TXM** and **A12 iOS 18.7.12 `22H390` PPL without runtime code-page patching**).

## Primary Sources Inspected

| Repository | Branch / Pin | Inspected Commit SHA | Role |
| --- | --- | --- | --- |
| `roothide/Dopamine2-roothide` | `3.x` (same HEAD as `roothide/Dopamine-roothide`) | `9617d75f476423fdfd33477299c8a1349eb6f375` | System-wide launchd + kernel-primitive + `dyldhook`/`systemhook`/`roothidehooks`/`hookd` runtime |
| `roothide/Dopamine1.x-roothide` | `1.x` | `cb9d8a03f0aa16f090bb783764bb93393f7908bf` | Historical `BaseBin/libfilecom` VNODE/plist IPC (`FCHandler.{h,m}`); removed in Dopamine 2 |
| `roothide/Bootstrap` | `main` | `053072440b88c9533c43df8cdcceb693d7a78ba4` | Bootstrap app (`AppEnabler`, `AppViewController`, `bootstrap.m`) |
| `roothide/Bootstrap-basebin` | submodule `basebin` | `7a466ed0e63cb99f3a0b020c6251801fec6f9db0` | Pre-Dopamine2 app-injection / optional-launchctl runtime (`bootstrap.dylib`, `bootstrapd`, `varClean`, `bsctl`, `roothidehooks`) |
| `roothide/RootHideManagerApp` | `main` | `50047a98fcc1da219cbf04935982ac2fb09af6fb` | Blacklist UI (`BlacklistViewController`), `varClean` UI/rules (`VarCleanRules.json`), environment detector |
| `roothide/ellekit` | `main` | `16e3e7ed223c24c86ca2aaab6e78ad7d8d5c1d2e` | RootHide-adapted `TweakLoader.dylib` (`libinjector.dylib`) and `libellekit.dylib` hooking engine |
| `roothide/libroothide` | `main` | `cb236f9cf1c5e2ac932611328998a62b4b133e33` | `roothideinit.dylib` + `libroothide.dylib` (`jbroot()`, `rootfs()`, `jbrand()`, `@loader_path/.jbroot`, `updatelink`) |
| `roothide/PatchLoader` | `main` | `76dba6571d25e28f2b6dbdfb88a7e8459b1a5684` | `roothidepatch.dylib` loader for `*.roothidepatch` JIT patches |

**Structural note on `BaseBin/libfilecom`:** `BaseBin/libfilecom` does **not** exist in `roothide/Dopamine2-roothide` (`9617d75f`); Mach/XPC `jbserver` (`BaseBin/launchdhook/src/jbserver/`) and `dyldhook`/`jbclient_mach` replaced it. In `roothide/Dopamine1.x-roothide` (`cb9d8a03`), `BaseBin/libfilecom/src/FCHandler.{h,m}` (`FCHandler.m:32-82`) implemented file-backed IPC by creating empty plist files watched with `DISPATCH_SOURCE_TYPE_VNODE` (`DISPATCH_VNODE_WRITE | DISPATCH_VNODE_DELETE`).

---

## 1. Upstream Generations & Architectural Split

Upstream RootHide spans two distinct injection models whose semantics—especially around **default app policy**, **blacklist vs. opt-in**, and **`varClean`**—must not be conflated:

1. **`roothide/Bootstrap` + `roothide/Bootstrap-basebin` (App-Injection / Optional `launchctl` Era):**
   - When `launchd` exploit support is absent (`!launchctl_support()`), only explicitly enabled apps get tweaks (`Bootstrap/AppEnabler.m:160-231`): removable apps are cloned to `*.appbackup` with a `.appbackup` marker (`backupApp`, `AppEnabler.m:142-158`), receive a `.jbroot` symlink inside the bundle (`AppEnabler.m:216`), and are re-patched/registered via `uicache -s -p` (`BaseBin` `appatch`/`uicache` + `.prelib`/`.tweaked`/`.original`/`.rebuild`). `launchdhook/main.m:753-931` (when launchctl mode *is* enabled on Bootstrap) or `bootstrap/exechook.c:64-80` only injects `bootstrap.dylib` into processes inside `jbroot("/")` or `/.sysroot/` (excluding `/basebin/`), and `preload/prelib.m:63-110` loads `@executable_path/.jbroot/basebin/bootstrap.dylib` into `.tweaked` apps.
   - Because stock daemons (`cfprefsd`, `SpringBoard`) are **not** system-wide hooked when `!launchctl_support()`, `Bootstrap` relies on client-side `prefshook.m` and background `bootstrapd/varClean.m` to delete leaked files in `/var/mobile/Library/`.
2. **`roothide/Dopamine2-roothide` (System-Wide `launchd` + Kernel Primitives Era):**
   - `launchdhook.dylib` is injected into PID 1 and spawns `systemhook-<jbrand>.dylib` system-wide into child processes (`BaseBin/launchdhook/src/roothider.m:106-118`, `spawn_hook.c:216`, `BaseBin/systemhook/src/common/common.c:122-404`), using **`dyldhook`** (`__DATA,__jbinfo`) + **`jbserver`** (`launchd` XPC/Mach) + **`hookd`** (`BaseBin/hookd/` on iOS 26+ / SDK 19+).
   - Third-party/User apps are **injected by default** and hidden selectively via an **opt-in blacklist** (`RootHideConfig.plist`), daemon XPC filtering (`xpc_hook.m`, `lsd.x`, `springboard.x`, `cfprefsd.x`, `runningboardd.x`), and zero-`/var/jb` path randomization (`.jbroot-<16HEX>`).

---

## 2. Process Spawn Interception & `DYLD_INSERT_LIBRARIES` Injection vs. Stripping

### 2.1 Hook Placement in PID 1 `launchd` and Child Processes (`Dopamine2-roothide`)

| Process | Interception Mechanism | Hook Entry Point | Source Citation |
| --- | --- | --- | --- |
| **PID 1 `launchd`** | `litehook_hook_function` inline hook on `__posix_spawn` | `roothide_launchd___posix_spawn_prehook` -> `posix_spawn_hook_shared` -> `roothide_launchd___posix_spawn_posthook` | `Dopamine2-roothide@9617d75f`: `BaseBin/launchdhook/src/spawn_hook.c:216-222`, `roothider.m:163-222,361-495` |
| **Child processes (iOS 16+)** | `litehook_hook_function` inline hooks on `__posix_spawn` and `__execve` | `roothide_systemhook___posix_spawn_prehook` (falls back from `execve` via `POSIX_SPAWN_SETEXEC` first, or `jbdExecTraceStart` on `EPERM`) | `Dopamine2-roothide@9617d75f`: `BaseBin/systemhook/src/main.c:438-440`, `roothider_main.c:200-395` |
| **Child processes (iOS 15)** | Writable function pointers in `libsystem_kernel.dylib` (`_posix_spawn_with_filter`, `_execve_with_filter`, no text patch needed) | `__posix_spawn_hook_with_filter`, `__execve_hook` | `Dopamine2-roothide@9617d75f`: `BaseBin/systemhook/src/main.c:442-450` |
| **Shared core logic** | Shared spawn/exec filter & `envp` builder | `spawn_exec_hook_common` (`spawn_config_for_executable`) | `Dopamine2-roothide@9617d75f`: `BaseBin/systemhook/src/common/common.c:122-404` |

### 2.2 Why `systemhook` Is Named `/usr/lib/systemhook-<16HEX>.dylib` (Virtual `unsandbox` Link)

In `Dopamine2-roothide`:
1. On `launchdhook` post-init after userspace reboot (`firstLoad == false`), `roothide_launchd_postinit` (`BaseBin/launchdhook/src/roothider.m:106-118`):
   - Renames `<JBROOT>/basebin/systemhook.dylib` to `<JBROOT>/basebin/systemhook-%016llX.dylib` using `jbinfo(jbrand)`.
   - Calls `unsandbox("/usr/lib", systemhookFilePath.fileSystemRepresentation)` (`BaseBin/libroothider/src/unsandbox{,1,2}.m`, using kernel primitives to link the file into `/usr/lib`'s kernel vnode/namecache **without** mounting `bindfs` over `/usr/lib`).
   - Sets `HOOK_DYLIB_PATH = "/usr/lib/systemhook-%016llX.dylib"`.
2. In every injected child process, `roothide_init()` sets `HOOK_DYLIB_PATH = strdup(dyld_image_path_containing_address(&__dso_handle))` (`BaseBin/systemhook/src/roothider_main.c:611`), dynamically discovering the exact randomized name for child-spawn propagation and self-stripping.
3. Because `/usr/lib/systemhook-<16HEX>.dylib` sits under `/usr/lib` virtually via kernel namecache and its CDHash is trustcached via `randomizeAndLoadBasebinTrustcache` (`BaseBin/libroothider/src/common.m:474-514`), `dyld` loads it even inside tightly sandboxed processes **before** any Data-volume sandbox extensions are consumed—matching the exact insight documented in Liter8 (`device/launchdhook/lhook.c:288-290`), except Dopamine2 uses a randomized `/usr/lib/systemhook-<16HEX>.dylib` whereas Liter8 uses static System-volume `/usr/lib/lhook` + `/usr/lib/systemhook.dylib`.

### 2.3 Exact Decision Tree: Inject vs. Omit vs. Strip (`DYLD_INSERT_LIBRARIES`)

1. **PID 1 Special Cases (`roothider.m:371-495` & `spawn_hook.c:99-216`):**
   - **Self-re-exec (`/sbin/launchd`):** intercepted in `roothider.m:384-388` (adds `POSIX_SPAWN_START_SUSPENDED`) and `spawn_hook.c:99-149` (preserves `launchdhook.dylib` via `environ`, see Section 7).
   - **Dopamine app guard (`roothider.m:391-407`):** blocks relaunching `/Dopamine` with `EPERM` if `launchdhookFirstLoad` is true or if `<path>.roothide` marker is missing.
   - **Early-boot passthrough (`spawn_hook.c:191-200`, `roothider.m:488-493`):** if `gInEarlyBoot` (until first `/usr/libexec/xpcproxy` spawn) or `launchdhookFirstLoad`, spawns pass directly to `__posix_spawn_orig_wrapper` with unmodified `envp`.
   - **Blacklisted apps (`roothider.m:429-486`):** Evaluated **before** `posix_spawn_hook_shared`! Triggers when `isBlacklistedPath(path)` is true, **or** on iOS 15 `arm64e` when `_SafeMode`/`_MSSafeMode` is set on a non-TrollStore removable app (`choicyBlocked`). Consequences:
     - **Zero `DYLD_INSERT_LIBRARIES` / zero `DYLD_IN_CACHE` / zero `dyldhook` check-in** (`__blacklisted_posix_spawn_orig_wrapper` calls `__posix_spawn_orig_wrapper`, skipping `roothide_launchd___posix_spawn_posthook` entirely).
     - Explicitly strips Choicy safe-mode env vars (`envbuf_unsetenv(&envc, "_SafeMode"); envbuf_unsetenv(&envc, "_MSSafeMode");`, `roothider.m:449-451`) so blacklisted apps do not even see Choicy's env markers.
     - On iOS 15 `arm64e`, blocks blacklisted app extensions (`/PlugIns/`, `/Extensions/`, `.appex/`) and prewarming (`ActivePrewarm`, `DYLD_USE_CLOSURES`) with `EPERM` to avoid spinlock panics (`roothider.m:437-444`).
     - Allocates a pre-spawn PID slot (`allocBlacklistProcessId()`, `roothider.m:461`) committed after `posix_spawn` returns (`commitBlacklistProcessId()`, `roothider.m:472`).
     - If the blacklisted app carries `_TrollStoreLite` (`roothider.m:261-324`), PID 1 trusts its bundle CDHashes (`trust_tslite_app_bundle`), suspends it briefly, and calls `systemwide_process_checkin` server-side—still **without** injecting `systemhook`.

2. **Allowed Spawns & Child-Process Filtering (`spawn_config_for_executable` & `spawn_exec_hook_common`, `common.c:122-404`):**
   - `spawn_config_for_executable(path, argv)` (`common.c:122-147`) returns flags (`kSpawnConfigTrust | kSpawnConfigInject`):
     - **Hardcoded `processBlacklist` (returns `0` — no trust, no inject):**
       - `/System/Library/Frameworks/GSS.framework/Helpers/GSSCred`
       - `/System/Library/PrivateFrameworks/DataAccess.framework/Support/dataaccessd`
       - `/System/Library/PrivateFrameworks/IDSBlastDoorSupport.framework/XPCServices/IDSBlastDoorService.xpc/IDSBlastDoorService`
       - `/System/Library/PrivateFrameworks/MessagesBlastDoorSupport.framework/XPCServices/MessagesBlastDoorService.xpc/MessagesBlastDoorService`
     - **User `<JBROOT>/basebin/config.plist` `"ProcessBlacklist"` array (`common.c:100-119,138-144`):** Exact path match returns `kSpawnConfigTrust` only (**trusts without injecting**). Cached via file `st_mtimespec`.
   - `shouldInsertJBEnv` is further cleared (`common.c:206-247`) when:
     - `!(spawnConfig & kSpawnConfigInject)`
     - `_SafeMode == "1"` or `_MSSafeMode == "1"` AND `!allowInjectWithSafeMode(path)` (`roothider_common.c:92-117` — allows Choicy to suppress `systemhook` from PID 1 on stock rootfs binaries and non-TrollStore App Store apps, while always allowing Choicy-exempt child spawns or TrollStore apps)
     - `proctype == POSIX_SPAWN_PROC_TYPE_DRIVER` (DriverKit)
     - `access(HOOK_DYLIB_PATH, F_OK) != 0` (fail-safe against crashing spawns if missing)
   - **Injecting (`common.c:331-340` & `roothider.m:183-187` / `roothider_main.c:290-294`):** Prepends `HOOK_DYLIB_PATH` to `DYLD_INSERT_LIBRARIES` if not already present, sets `DYLD_IN_CACHE=0` and `DYLD_SHARED_REGION=use` (so `dyldhook` runs instead of `dyld_in_cache` and avoids `DATA_CONST` `vm_protect` failures), and scales `memlimit_active`/`memlimit_inactive` by `jetsamMultiplier` (default `3x`, `common.c:252-266`).
   - **Stripping (`common.c:342-371`):** When `!shouldInsertJBEnv`, **actively strips** `HOOK_DYLIB_PATH` from any pre-existing `DYLD_INSERT_LIBRARIES` (preserving other third-party dylibs via `:` tokenization, or calling `envbuf_unsetenv` if `HOOK_DYLIB_PATH` was the sole entry) and unsets `_SafeMode` and `_MSSafeMode`.
   - **Self-cleanup inside target process (`systemhook/src/main.c:399-404`, `roothider_main.c:582-592`):** Immediately after check-in, `systemhook` unsets `DYLD_INSERT_LIBRARIES` (if exact match `HOOK_DYLIB_PATH`), unsets `DYLD_IN_CACHE` (if `"0"`), and unsets `DYLD_SHARED_REGION` (if `"use"`), so `getenv()` inside the running process or unhooked children observes clean stock env vars.

3. **Comparison with `Bootstrap-basebin`:**
   - `bootstrap/exechook.c:64-141` does the inverse: default-deny (`should_inject = false`) unless the spawned binary path is inside `jbroot("/")` (excluding `jbroot("/basebin/")`) or `xpcproxy` redirected it into `jbroot("/.sysroot/")`. For everything else, `exechook.c:116-141` strips `/basebin/bootstrap.dylib` from `DYLD_INSERT_LIBRARIES`. On non-launchd Bootstrap setups, `launchdhook/main.m:753-931` only injects `/.prelib` into `.tweaked` App Store bundles (`clonefile`'d transiently around `posix_spawn` and immediately `unlink`/`link`'d back to `.original` after spawn at lines `916-931`!) and injects `bootstrap.dylib` into `jbroot("/")`, `/.sysroot/`, or `jbroot("/Applications/")`.

---

## 3. `JB_ROOT_PATH` / `JBRAND` / `jbroot()` Discovery Without Environment Variable Leaks

Upstream `Dopamine2-roothide` intentionally emits **zero** `JB_ROOT_PATH`, `JBRAND`, or `/var/jb` environment variables into child processes. Discovery forms a five-stage chain:

```
  [Disk Layout]
  /var/containers/Bundle/Application/.jbroot-<16HEX>   (primary jbroot, checksummed 64-bit hex)
  /var/mobile/Containers/Shared/AppGroup/.jbroot-<16HEX>/var  <-- symlinked by <JBROOT>/private/var
        │
        ├──(1) launchdhook.dylib constructor (PID 1):
        │       dladdr(&initializer) -> strips "/basebin/launchdhook.dylib" -> gSystemInfo.jailbreakInfo.rootPath
        │       launchdhook Mach/XPC server holds jbinfo(rootPath), jbinfo(jbrand), LAUNCHD_UUID
        │
        ├──(2) dyldhook (child entry, BEFORE _dyld_start):
        │       Checks _simple_getenv(envp, "DYLD_INSERT_LIBRARIES") contains "/systemhook"
        │       -> jbclient_mach_process_checkin() via bootstrap_port to PID 1 (jbdomain_systemwide)
        │       -> blocked if isBlacklistedToken(&clientToken)
        │       -> receives jbRootPath, bootUUID, 3 sandbox extensions -> consumes tokens immediately
        │       -> populates dyld __DATA,__jbinfo (LC_UUID prefixed "DOPA")
        │
        ├──(3) systemhook-<16HEX>.dylib constructor:
        │       Reads __DATA,__jbinfo via parse_dyldhook_jbinfo() (fallback: jbclient_process_checkin())
        │       -> stores JB_RootPath (returned by get_jbroot() / JBROOT_PATH())
        │       -> hooks dyld4 gDyld/gAPIs -> dyld_dlsym_hook -> sandbox_apply_hook re-consumes tokens
        │       -> dlopen(JBROOT_PATH("/usr/lib/roothideinit.dylib"), RTLD_NOW)
        │
        └──(4) roothideinit.dylib + libroothide.dylib (for tweaks & jb binaries):
                roothideinit.dylib ctor calls dladdr((void*)bootstrap) -> strips "/usr/lib/roothideinit.dylib"
                -> validates is_jbroot_name / resolve_jbrand_value -> exports __roothideinit_JBROOT & __roothideinit_JBRAND
                -> libroothide jbroot()/rootfs()/jbrand() reads __roothideinit_{JBROOT,JBRAND} directly
                -> @loader_path/.jbroot resolved by dyld4::Loader::expandAtLoaderPath hook OR .jbroot symlinks
```

Exact primary-source mechanics for each stage:

1. **Checksummed Dual-Directory Layout (`DOBootstrapper.m`):**
   - `jbrand_new()` (`Dopamine2-roothide@9617d75f`: `Application/Dopamine/Jailbreak/DOBootstrapper.m:944-949`) picks a 64-bit random integer whose low byte equals the XOR of its upper 7 bytes (`value>>8 ^ value>>16 ^ ... ^ value>>56`). `is_jbroot_name` and `resolve_jbrand_value` (`DOBootstrapper.m:882-918`; `roothide/libroothide@cb236f9c`: `common.c:7-53`) enforce exact `".jbroot-" + 16 hex chars` length (`8 + 16 = 24`) and checksum equality.
   - `DOBootstrapper.m:1079-1125` places binaries at `/var/containers/Bundle/Application/.jbroot-<16HEX>` and moves mutable `/var` into `/var/mobile/Containers/Shared/AppGroup/.jbroot-<16HEX>/var` (because `Bundle/Application` and `AppGroup` require separate sandbox extension classes: `generate_sandbox_extensions` at `BaseBin/libroothider/src/common.m:447-472` issues `com.apple.app-sandbox.read` (or `read-write` for platform processes) on `AppGroup/.jbroot-<16HEX>/`, and `com.apple.app-sandbox.read` + `com.apple.sandbox.executable` on `Bundle/Application/.jbroot-<16HEX>/`).
2. **PID 1 Self-Discovery (`launchdhook/src/main.m:115-124`):**
   - `launchdhook.dylib` invokes `dladdr(&initializer, &selfInfo)` and pops two path components (`/basebin/launchdhook.dylib`) to populate `gSystemInfo.jailbreakInfo.rootPath`, before `boomerang_recoverPrimitives()` completes.
3. **Pre-`dyld_start` Mach Check-In (`dyldhook/src/main.c:51-76,207-223`, `jbdomain_roothide.c:14-23`, `jbdomain_systemwide.c:66-71,205-274`):**
   - `dyldhook_init()` bails immediately if `DYLD_INSERT_LIBRARIES` is absent or lacks `"/systemhook"`. Otherwise `dyldhook_perform_checkin()` sends a raw Mach RPC (`jbclient_mach_process_checkin`) to PID 1's `jbserver` **before** userland initializes, stores `jbRootPath`, `bootUUID`, and `sandboxExtensions` into dyld's `__DATA,__jbinfo` section, and calls `sandbox_extension_consume`.
   - `systemwide_domain_allowed()` calls `roothide_domain_allowed(clientToken)`, which immediately returns `false` if `isBlacklistedToken(&clientToken)` is true (`jbdomain_roothide.c:14-23`, `jbdomain_systemwide.c:66-71`). Blacklisted/stock processes therefore get no reply even if they probe `jbserver`.
4. **`systemhook` Recovery & Re-Sandboxing (`systemhook/src/main.c:58-103,347-395,460-472`):**
   - Checks `parse_dyldhook_jbinfo` (requires `LC_UUID` starting with `"DOPA"` and `DYLD_STATE_CHECKED_IN`), falling back to `jbclient_process_checkin()` if `dyldhook` wasn't active (e.g., iOS 16 `xpcproxy` or `dyld_patch` disabled). Hooks `dyld4::gDyld` slot `17` / `dyld4::gAPIs` slot `16` via data-pointer PAC re-signing (`dyld_hook_routine` + `dyld_dlsym_hook`, `__attribute__((musttail))`) to return `sandbox_apply_hook` whenever `libsandbox` resolves `sandbox_apply`, re-consuming `JB_SandboxExtensions` after profile application.
5. **`roothideinit.dylib` + `@loader_path/.jbroot` (`libroothide@cb236f9c` + `dyldhook/src/roothider.c`):**
   - `roothider_init_with_checkin()` calls `dlopen(JBROOT_PATH("/usr/lib/roothideinit.dylib"), RTLD_NOW)` (`roothider_main.c:629`).
   - `libroothide/init.c:17-58` locates `roothideinit.dylib` via `dladdr((void*)bootstrap, &di)`, strips `"/usr/lib/roothideinit.dylib"`, validates `is_jbroot_name` and `resolve_jbrand_value`, and exports `__roothideinit_JBROOT` and `__roothideinit_JBRAND` (`jbroot.c:15-21`). Thus `jbroot()`, `rootfs()`, and `jbrand()` inside `libroothide.dylib` **never touch environment variables**.
   - Every RootHide `.dylib`/binary links `@loader_path/.jbroot/usr/lib/libroothide.dylib` (`libroothide/Makefile:27,33,45,51`; `ellekit/roothide/libroothide.tbd:10`). Either `dyld4::Loader::expandAtLoaderPath` hook intercepts `@loader_path/.jbroot` and replaces it with `jbinfo_get_jbroot()` (`dyldhook/src/roothider.c:12-39`), **or** physical `.jbroot` symlinks created alongside Mach-Os (`ensure_jbroot_symlink`, `BaseBin/libroothider/src/common.m:382-446`; fixed up by `updatelinks.sh` / `DOBootstrapper.m:1418-1430`) resolve `@loader_path/.jbroot` cleanly inside standard `dyld`.
   - For jailbroken CLI/root binaries inside `<JBROOT>`, `redirect_paths` (`roothider_main.c:76-173`) also rewrites `CFFIXED_USER_HOME` to `<JBROOT>/<pw_dir>` (unless containerized under `/private/var/mobile/Containers/Data/`), `chdir`s `cwd` from `"/"` -> `<JBROOT>` when spawned by PID 1, and loads `roothidehooks.dylib`'s `pathhook` (`__CFCopyHomeDirURLForUser` hook) if `_CFCanChangeEUIDs()`.

**Contrast with `Bootstrap` (`app-injection`):** Non-launchd-tethered apps read `<AppBundle>/.rebuild` plist (`jbroot`, `jbrand`, `sb_token`) in `preload/prelib.m:69-78` and `dlopen("@executable_path/.jbroot/basebin/bootstrap.dylib")`.

---

## 4. App Blacklist / Whitelist Architecture, Formats, Functions & Toggles

### 4.1 Default Policy: Dopamine2 (Opt-Out Blacklist) vs. Bootstrap (Opt-In)

| Aspect | `Dopamine2-roothide` (`9617d75f`) | `Bootstrap` + `Bootstrap-basebin` (`05307244` / `7a466ed0`) |
| --- | --- | --- |
| **Default app policy** | **Default-allow (opt-out blacklist):** absent entries return `false` (`isBlacklistedApp`, `blacklist.m:82-86`). | **Per-app opt-in ("blacklisted by default"):** `AppEnabler.m` must clone/backup & patch removable apps; `BlacklistViewController.m:344-348` refuses enabling RootHide Blacklist when `.bootstrapped`/`.thebootstrapped` is present. |
| **Whitelist Mode** | UI switch `"Whitelist Mode"` (`whitelistMode`) exists in `RootHideManagerApp` (`SettingViewController.m:33-39`) but is hardcoded **`"disabled": @YES`** and unread by `Dopamine2-roothide/BaseBin/libroothider/src/blacklist.m`. | Not applicable; AppList in `Bootstrap` (`AppViewController.m`) itself acts as a manual per-app opt-in whitelist (`enableapp`/`disableapp`). |
| **Builtin exemptions** | `builtinApps()` exempts `com.opa334.Dopamine-roothide` and `<JBROOT>/basebin/.AppIdentifier` (`blacklist.m:54-68`). | `AppViewController.m:168-180` filters `.TrollStorePersistenceHelper`, `.Bootstrap`, and honors optional `jbroot(@"/.showcase.plist")` allowlist for User apps. |

### 4.2 Exact Config Files, Formats & Match Semantics

1. **`<JBROOT>/var/mobile/Library/RootHide/RootHideConfig.plist`** (`BaseBin/libroothider/src/blacklist.m:75`, `RootHideManagerApp/RootHide/AppDelegate.m:19`):
   - **Format:** Cocoa NSDictionary plist.
   - **Schema:** `{ "appconfig": { "<CFBundleIdentifier>": <BOOL>, ... }, "settings": { ... } }`.
   - **Resolution (`isBlacklistedPath(path)`, `blacklist.m:10-95`):**
     1. `getAppBundlePathFromSpawnPath(path)` runs `realpath()`, enforces prefix `/private/var/containers/Bundle/Application/`, verifies the directory segment directly after `Application/` is an exact 36-char UUID (`sizeof("00000000-0000-0000-0000-000000000000") - 1` — which automatically **excludes** `.jbroot-<16HEX>` of length 24!), and locates the `.app/` component (so both the main app executable and `.app/PlugIns/*.appex/` share the parent `.app/Info.plist`).
     2. Reads `<bundlePath>/Info.plist[@"CFBundleIdentifier"]`.
     3. Calls `isBlacklistedApp(identifier)`: returns `false` if in `builtinApps()`, else returns `[roothideConfig[@"appconfig"][@(identifier)] boolValue]` (default `false` if missing/nil).

2. **`<JBROOT>/basebin/config.plist`** (`BaseBin/systemhook/src/common/common.c:100-147`):
   - **Format:** Plist read via `xpc_create_from_plist`, mtime-cached per process via `stat().st_mtimespec`.
   - **Key `"ProcessBlacklist"`:** `Array<String>` of **exact executable paths** (matched via `strcmp`). Matching binaries receive `kSpawnConfigTrust` (trustcached if needed) **without** `kSpawnConfigInject`.

3. **Compiled-in Exclusions:**
   - `processBlacklist[4]` (`GSSCred`, `dataaccessd`, `IDSBlastDoorService`, `MessagesBlastDoorService`) in `BaseBin/systemhook/src/common/common.c:126-136` -> returns `0` (neither trust nor inject).
   - `should_enable_tweaks()` in `BaseBin/systemhook/src/main.c:199-256` -> disables `TweakLoader.dylib` (while keeping `systemhook` active!) for `<JBROOT>/basebin/.safe_mode`, `DISABLE_TWEAKS=1`, Dopamine app (`jbclient_dopamine_is_jailbroken`), `_SafeMode`/`_MSSafeMode=1`, `/usr/libexec/xpcproxy`, and iOS 16+ `logd`, `logd_helper`, `notifyd`, `usermanagerd`.

### 4.3 `isBlacklistedToken` / `isBlacklistedPid` Lifecycle (`blacklist.cpp`)

Because `posix_spawn()` inside PID 1 triggers synchronous kernel->`amfid`->`launchd` Mach/XPC calls **before** `posix_spawn` returns `*pidp` to `launchdhook`, `BaseBin/libroothider/src/blacklist.cpp:22-150` (`Bootstrap-basebin/common/blacklist.cpp:22-150`) uses lock-split two-tier tracking guarded by `pthread_rwlock_t` and keyed by `(pid, pidversion)` to eliminate PID-reuse false positives:
1. Pre-spawn (`roothider.m:461`): `allocBlacklistProcessId()` inserts a heap `pid_t *blacklistedPidp` initialized to `0` into `uncachedBlacklistedProcesses`. Note XNU copies out `*pidp` before userland executes in the child (`roothider.m:453-456`).
2. Lookup (`isBlacklistedToken` uses `audit_token_to_pidversion(*token)`; `isBlacklistedPid` uses `proc_get_pidversion(pid)`): `_isBlacklistedProcess` scans `uncachedBlacklistedProcesses` (matching `*ptr == pid && proc_get_pidversion(*ptr) == pidversion`) and `blacklistedProcessesState` (`map<pid_t, int>` storing `pid -> pidversion`).
3. Post-spawn (`roothider.m:472`): `commitBlacklistProcessId(blacklistedPidp)` moves `(pid -> pidversion)` into `blacklistedProcessesState`, erases `pidp`, and frees it.

### 4.4 How RootHide Manager & CLIs Toggle Apps

- **RootHide Manager (`RootHideManagerApp@50047a98`):**
  - `BlacklistViewController.m:331-398` updates `appconfig[app.bundleIdentifier] = @(switchInCell.on)` in `<JBROOT>/var/mobile/Library/RootHide/RootHideConfig.plist` (`AppDelegate.m:24-30`) and immediately calls `killAllForBundle(app.bundleURL.path.UTF8String)`. Refuses if `.appbackup`/`.jbroot` Bootstrap artifacts exist (`lines 353-367`). Long-press (`lines 284-328`) offers `Clear App Data` (`AppDataCleaner/AppDataCleaner.m`).
- **Bootstrap app (`Bootstrap@05307244`):**
  - `AppViewController.m:329-390` blocks enabling tweaks if `isBlacklistedApp` is already true (`lines 339-343`), kills running app processes, and spawns `Bootstrap enableapp|disableapp <bundlePath>` -> `enableForApp()`/`disableForApp()` (`AppEnabler.m:160-298`).
- **CLI gap (`jbctl` & `bsctl`):** Neither `Dopamine2-roothide/BaseBin/jbctl/src/main.m:15-140` nor `Bootstrap-basebin/bsctl/main.m:24-123` provides a subcommand to toggle `RootHideConfig.plist`. `jbserver` only exposes read-only `JBS_ROOTHIDE_BLACKLIST_CHECK` (`checktype` = `"pid"` | `"path"` | `"bundle"`, `jbdomain_roothide.c:100-128`, `jbclient_roothide.c:110-165`).

---

## 5. `varClean` Rules, Daemon Filtering & Detection-Hiding Hygiene

### 5.1 What Jailbreak Detectors Probe vs. RootHide Defenses

| Detection Vector | Upstream RootHide Defense | Primary-Source Citation |
| --- | --- | --- |
| **`/var/jb` & legacy Xina `/var/*` symlinks** | Explicitly deleted during bootstrap preparation (`/var/jb`, `/var/{alternatives,ap,apt,bin,...}`). No `/var/jb` on `/`. | `Dopamine2-roothide@9617d75f`: `DOBootstrapper.m:1252-1317`; `Bootstrap@05307244`: `bootstrap.m:492-495` |
| **Predictable JB directory paths** | `.jbroot-<16HEX>` placed in `Bundle/Application` & `AppGroup` and **re-randomized** on every jailbreak via `ReRandomizeBootstrap:`. | `Dopamine2-roothide@9617d75f`: `DOBootstrapper.m:1141-1175,1222-1239` |
| **Known/static Mach-O CDHashes** | Rewrites `firstsection.segname[8..15]` of `/basebin/*` (including `dyldhook` / `systemhook`) with `jbrand` and recomputes page-0 hash before trustcache upload. | `Dopamine2-roothide@9617d75f`: `BaseBin/libroothider/src/recdhash.m:170-269` |
| **`bindfs` mounts on `/usr/lib` (`getmntinfo`/`statfs`)** | Uses kernel `unsandbox("/usr/lib", systemhookFilePath)` instead of `bindfs`; `RootHideManagerApp` explicitly warns on non-stock `bindfs` mounts. | `Dopamine2-roothide@9617d75f`: `roothider.m:115`; `common.m:541-547`; `RootHideManagerApp@50047a98`: `AppDelegate.m:237-263` |
| **`/usr/lib/systemhook.dylib` filename** | Renamed to `/usr/lib/systemhook-<16HEX>.dylib`. (Note: `systemhook` is never even inserted into blacklisted apps.) | `Dopamine2-roothide@9617d75f`: `roothider.m:106-118` |
| **`DYLD_INSERT_LIBRARIES`, `DYLD_IN_CACHE`, `_SafeMode`** | Omitted from blacklisted spawns + actively stripped if inherited; self-`unsetenv` in `systemhook` after load. | `Dopamine2-roothide@9617d75f`: `common.c:343-371`, `roothider.m:446-451`, `systemhook/src/main.c:399-404`, `roothider_main.c:582-592` |
| **Tweak/JB app plists in `/var/mobile/Library/Preferences/`** | `cfprefsd.x` hooks `CFPrefsGetPathForTriplet` & `handleMessage:fromPeer:replyHandler:` to redirect non-system plists into `jbroot(...)` (denying redirection for blacklisted PIDs). | `Dopamine2-roothide@9617d75f`: `BaseBin/roothidehooks/src/cfprefsd.x:11-182` |
| **SplashBoard snapshots (`/var/mobile/Library/SplashBoard/Snapshots/`)** | `springboard.x` redirects `XBSnapshotContainerIdentity.snapshotContainerPath` into `jbroot(...)` (bypassing `F_SETPROTECTIONCLASS` failures) and hides sensitive/jb apps in `FBSApplicationLibrary.applicationInfoForBundleIdentifier:` on requests from blacklisted PIDs. | `Dopamine2-roothide@9617d75f`: `BaseBin/roothidehooks/src/springboard.x:6-111` |
| **URL schemes (`canOpenURL:`), LaunchServices, App Extensions, UTTypes** | `lsd.x` hooks `_LSCanOpenURLManager`, `_LSURLOverride`, `_LSDOpenClient`, `_LSDReadClient` / `_UTEnumerateTypes*`, and `_resolveQueries:` to hide jailbreak URL schemes, bundle IDs, UTTypes, and PlugIns from blacklisted PIDs. | `Dopamine2-roothide@9617d75f`: `BaseBin/roothidehooks/src/lsd.x:30-232,262-360,531-615` |
| **Launchd job lists / PID paths / coalitions via XPC** | `xpc_hook.m` intercepts blacklisted `xpc_receive_mach_msg` & replies: wipes job `name` on subsystem `2` routine `708`, rewrites `pid` to `INT_MAX` on subsystem `6` routine `301`, strips coalition `cid`/`name`/`bundle_identifier` + returns error `3` on subsystem `3` routine `829`. | `Dopamine2-roothide@9617d75f`: `BaseBin/libroothider/src/xpc_hook.m:110-211,271-367` |
| **Environment checks (`22`/`2222`/`44`/`27042`, `/private/preboot`, VPN)** | `RootHideManagerApp` warns users on launch about open Dropbear/SSH/Frida TCP ports on `127.0.0.1`, `/private/preboot` legacy rootless files, `bindfs`, and HTTP proxies. | `RootHideManagerApp@50047a98`: `AppDelegate.m:201-327` |

### 5.2 `varClean` Rules (`Bootstrap-basebin` + `RootHideManagerApp`)

Two distinct mechanisms carry the `varClean` name:
1. **Background `bootstrapd/varClean.m` (`Bootstrap-basebin@7a466ed0`):**
   - Disabled completely when `launchctl_support()` is true (`varClean.m:89-91,137-139`) or when `<JBROOT>/var/mobile/.allow_url_schemes` exists (`varClean.m:24-26,130-132`).
   - Attaches `DISPATCH_SOURCE_TYPE_VNODE` kqueue monitors (`DISPATCH_VNODE_WRITE`) on `/var/mobile/Library/Preferences`, `SplashBoard/Snapshots`, and `Saved Application State` (`varClean.m:6-16,44-85`) plus an auto-clean watcher on `SplashBoard/Snapshots` (`varClean.m:112-172`). When triggered on tweaked jailbreak apps (registered in `varCleanDict`), removes their files in those 3 forced paths after a 1s debounce, and cleans all 8 pattern families (`Preferences/*.plist`, `SplashBoard/Snapshots/*`, `Saved Application State/*.savedState`, `Caches/*`, `WebKit/*`, `Cookies/*.binarycookies`, `HTTPStorages/*`, `Application Support/Containers/*`) when `all == true`. `AppDelegate.m:74-102` in `RootHideManagerApp` also runs a 4-second `0.1s` NSTimer cleaning its own `/var/mobile/Library/*` traces upon backgrounding.
2. **Interactive `VarCleanController.m` & `VarCleanRules.json` (`RootHideManagerApp@50047a98`):**
   - `AppDelegate.m:2065-2090` validates `varCleanRules.json` via CRC32 (`VARCLEANRULESHASH`), compiles it into `jbroot(@"/var/mobile/Library/RootHide/varCleanRules.plist")`, and creates `varCleanRules-custom.plist`.
   - `VarCleanRules.json:1-749` specifies per-directory `"default"` (`"whitelist"` | `"blacklist"`), `"whitelist"`, and `"blacklist"` arrays with exact names, `"match": "include"`, or `"match": "regexp"` rules across **19 paths**:
     - `/var` (flags `jb`, `stash`, `bin`, `apt`, `dpkg`, `etc`, `usr`, `ssh`, `.keep_symlinks`, etc.)
     - `/var/log` (`default: blacklist`, allows `^com\.apple\.`, `asl`, `mDNSResponder`, `ppp`)
     - `/var/containers`, `/var/containers/Bundle` (flags `dylib`, `xina`)
     - `/var/root`, `/var/root/Library`, `/var/root/Library/{Application Support, Caches, HTTPStorages, Preferences}` (`shshd`, `FilzaHelper`, `com.xina.*`, `ws.hbang.Terminal.plist`)
     - `/var/mobile` (flags `log.txt`, `.ekenablelogging`, `.eksafemode`, `Serotonin.jp2`, `zp.unject.plist`), `/var/mobile/.ssh` (`known_hosts*`, `authorized_keys`), `/var/mobile/Media`, `/var/mobile/Documents`
     - `/var/mobile/Library` (extensive allowlist + flags `Sileo`, `Filza`, `Flex3`, `SBSettings`, `iCleaner`), `/var/mobile/Library/Logs` (`Cydia`), `/var/mobile/Library/UserConfigurationProfiles/PublicInfo/` (`Flex3Patches.plist`)
     - `/var/mobile/Library/{Preferences, Application Support, Application Support/Containers, SplashBoard/Snapshots, Caches, Saved Application State, WebKit, Cookies, HTTPStorages}` (flagging `com.roothide.manager`, `Dopamine*`, `Filza`, `Sileo`, `Zebra`, `Flex`, `Cephei`, etc.)
     - `/var/tmp` (`default: blacklist`, whitelisting UUID dirs, `^com\.apple\.`, `SSOBackup-`, `CFNetworkDownload_`, `NSIRD_*`, etc. — note **not `/tmp/bin`**, see Section 8)
     - `/var/db/com.apple.xpc.roleaccountd.staging` and `.../exec` (staging XPC leftovers).

---

## 6. `ElleKit` / `TweakLoader.dylib` / `TweakInject` & Implications for TXM / PPL

### 6.1 Does Upstream RootHide `TweakLoader.dylib` Hardcode `/var/jb`?

**No.** Primary sources prove `/var/jb` was deliberately removed from both `systemhook` and `roothide/ellekit`:
1. **Packaging (`roothide/ellekit@16e3e7ed`: `Makefile:53-81`):** `deb-ios-roothide` sets `INSTALL_PREFIX = ""` (empty, whereas `deb-ios-rootless` uses `/var/jb`), placing `usr/lib/ellekit/libinjector.dylib`, `usr/lib/libellekit.dylib`, `usr/lib/ellekit/MobileSafety.dylib`, `usr/lib/TweakInject/`, and symlink `usr/lib/TweakLoader.dylib -> /usr/lib/ellekit/libinjector.dylib` directly inside `.jbroot-<16HEX>`.
2. **Injector (`roothide/ellekit@16e3e7ed`: `injector/injector.c:43-49,458-502`):** Upstream's `/var/jb` probe at line 458 is commented out (`rootless = true;`), and every path uses `jbroot(...)` from `<roothide/roothide.h>`:
   - `jbroot("/usr/lib/TweakInject/")` (`injector.c:44`)
   - `jbroot("/usr/lib/ellekit/MobileSafety.dylib")` (`injector.c:46`)
   - `jbroot("/usr/lib/ellekit/OldABI.dylib")` (`injector.c:48`)
   - `jbroot("/var/mobile/.eksafemode")` (`injector.c:493`)
   - `jbroot("/Library/MobileSubstrate/DynamicLibraries")` (`injector.c:499`)
3. **Dynamic Resolution Chain:**
   - `Dopamine2-roothide` loads tweaks via `dlopen(JBROOT_PATH("/usr/lib/TweakLoader.dylib"), RTLD_NOW)` (`systemhook/src/main.c:534-539`), **after** `roothider_main.c:629` has `dlopen`ed `JBROOT_PATH("/usr/lib/roothideinit.dylib")`. (The comment on `main.c:532` saying `"We can hardcode /var/jb here"` is stale upstream prose from non-roothide Dopamine.)
   - `ellekit` targets link `roothide/libroothide.tbd` (`ellekit.xcodeproj/project.pbxproj:793,850`), whose install name is **`@loader_path/.jbroot/usr/lib/libroothide.dylib`** (`ellekit/roothide/libroothide.tbd:10`). At `dlopen` time, `@loader_path/.jbroot` resolves either via `dyldhook`'s `dyld4::Loader::expandAtLoaderPath` hook (`Dopamine2-roothide`: `BaseBin/dyldhook/src/roothider.c:12-39`) OR via physical `.jbroot -> <JBROOT>` symlinks inside `/usr/lib/`, `/usr/lib/ellekit/`, `/usr/lib/TweakInject/`, etc. (`BaseBin/libroothider/src/common.m:382-446`, `updatelinks.sh`). Once loaded, `libroothide` reads `__roothideinit_JBROOT` exported by `roothideinit.dylib` (`dladdr`, `libroothide/init.c:17-58`).

### 6.2 How Upstream `ElleKit` & `systemhook` Mutate Code vs. Data

- **C function hooking (`ElleKit`):** `EKHookMemoryRaw_impl` (`roothide/ellekit@16e3e7ed`: `ellekitc/ellekitc.m:108-142`) first probes `dlsym(RTLD_DEFAULT, "substrate_hook_memory")` and `"substrate_vm_protect"`, falling back to `custom_mach_vm_protect(..., VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)` -> `manual_memcpy` -> `VM_PROT_READ | VM_PROT_EXECUTE` -> `sys_icache_invalidate`. `Hook.swift` (`ellekit/Languages/C/Hook.swift:64-179,233-244`) patches target instructions in-place (branch/`adrp+movk+br`/16-byte `ldr` or `NearbyTrampoline` RX page) via `EKHookMemoryRaw`. Note that `EKJITLessHook` (`ellekitc/JITLess.c:21-180`, `Exception.swift`, hardware debug registers `bvr`/`bcr` + `EXC_MASK_BREAKPOINT`) exists only for **6 hooks max** and its fallback call site in `Hook.swift:64-70,173-179` is **commented out**.
- **Objective-C hooking (`ElleKit`):** `messageHook` / `MSHookMessageEx` (`Objective-C.swift:10-30`) and `hookClassPair` (`lines 46-70`) use ObjC runtime `class_replaceMethod` / `class_addMethod` — pure writable data-structure updates (**no `__TEXT` writes**).
- **`Dopamine2-roothide` `systemhook` & `hookd`:** `roothidehooks` (`cfprefsd.x`, `springboard.x`, `lsd.x`, `runningboardd.x`) and `roothidepatch.dylib` (`PatchLoader.c`) rely heavily on `MSHookFunction` / `DobbyHook` / `litehook_hook_function` text patching, requiring JIT / invalid-page execution (`PLRequiredJIT()`). On iOS 26+ (SDK 19+), Dopamine2 spawns `/basebin/hookd` from `launchdhook` (`hookd_provider.c`, `BaseBin/hookd/src/main.c`) and routes `vm_protect` (`VM_PROT_EXECUTE` / `VM_PROT_COPY`) + `litehook_hook_memory_hookd` through `hookd` out-of-process Mach RPCs using kernel-elevated rights (`common.c:489-516`, `main.c:407-435,927-931`).

### 6.3 Implications for Liter8 Targets (A13 TXM iOS 27 vs. A12 PPL `22H390`)

| Technique / Component | **A13 iOS 27 (TXM + SPTM, `n104ap`)** | **A12 iOS 18.7.12 (`22H390`, PPL, NO runtime code-page patching)** | Primary-Source Basis |
| --- | --- | --- | --- |
| **Static TXM / PPL boot capability** | **`TXMBootPermissiveResolver`** enables permissive TXM flags + selector-42 / validator debug-mapping branches (errors 29 & 30 + `task_for_pid` byte covering error 37). Processes can map/copy & execute modified code pages (`VM_PROT_COPY` -> `rwx`/`r-x`) without `hookd`. | **`ios18_7_12-22H390-d331`** registers **`KernelPPLTrustCacheResolver` + `KernelPPLRestrictedEntitlementsResolver`**, deliberately **no** `kernel-codesign-invalid` (`KernelCodeSigningResolver.requiredRecords` returns `[]`). **`BootJIT`** (`134` live records) has **zero** `kernel-ppl-allow-invalid`, `kernel-vm-fault-cs-bypass`, or `kernel-vm-map-protect` patches! | `TXMPlanResolvers.swift:50-65`; `TXMDebugMappingResolver.swift:3-37`; `FirmwareProfile.swift:124-164`; `KernelCodeSigningResolver.swift:3-43`; `KernelPlanResolvers.swift:80-90` |
| **Stock/ad-hoc `.dylib` `dlopen` (`TweakLoader`, tweaks)** | **Works** once ad-hoc signed (`flags=0x2` via `tweaksign.sh`) and trustcached (or covered by permissive TXM). (`flags=0x0` fails silently in SpringBoard.) | **Supported in principle** via `StaticTrustCache.img4` + `t8020-loaded-trust-cache-xnu11417-v1` + `t8020-pmap-cs-devmode-xnu11417-v1` (**hardware-unverified** until `22H390` reaches normal boot). | `tweaksign.sh:11-25`; `IPSWManifest.swift:84,937`; `UNTETHERED_USERSPACE_REBOOT.md:281-287` |
| **Runtime C text hooking (`MSHookFunction`, `LHHookFunctions`, `litehook`, `DobbyHook`, `PatchLoader`, `LHExecMemory`)** | **Works** via `TXMBootPermissiveResolver` debug-mapping relaxation + `custom_mach_vm_protect` inside `EKHookMemoryRaw_impl`. Does **not** need Dopamine2's kernel-R/W `hookd` daemon. | **BLOCKED / FATAL (`CODESIGNING / Invalid Page`)**: `EKHookMemoryRaw_impl` `VM_PROT_COPY` + `VM_PROT_EXECUTE` or `LHExecMemory` RX transitions fail PPL signature checks. All inline C hooks (`bootstrap.c`'s `DobbyHook`, `roothidepatch.dylib`, `roothidehooks` `%hookf`/`MSHookFunction`, C-hooking tweaks) crash the host process. | `KernelCodeSigningResolver.swift:3-8`; `FirmwareProfile.swift:144-164`; `ellekitc.m:108-142`; `Libhooker.swift:63-97` |
| **`DYLD_INTERPOSE` (`__DATA,__interpose`)** | **Works** (`dyld` applies fixups in writable `__DATA`). Used by `lhook.c`, `l8pair`, `l8wifi`, `l8remotepairing`. | **PPL-safe** (`__DATA` fixups, zero `__TEXT` modification). Cannot intercept intra-image calls or raw syscalls (`__posix_spawn` inside `libsystem_kernel` calls without PLT/GOT entry). | `lhook.c:21-28,439-440`; `Bootstrap-basebin/launchdhook/main.m:653-667`; `device/README.md:102-175` |
| **ObjC `MSHookMessageEx` / `LBHookMessage` / `method_setImplementation`** | **Works** (`Objective-C.swift:10-30`, `class_replaceMethod` / `method_setImplementation`). | **PPL-safe & hardware-validated** on `d331pap` `22H390` (`l8localauth.dylib` uses `method_setImplementation` in `l8_hooking.h:158`, zero crashes under `22H390` PPL). | `device/README.md:229-231,267-271`; `l8_hooking.h:122-164`; `Objective-C.swift:10-30` |
| **`dyldhook` + `task_for_pid`/`vm_remap` of `dyld` & kernel `unsandbox()`** | **Incompatible with Liter8 tether model** (no runtime `tfp0`/kwrite daemon in normal boot; `n104` keeps `fw get-boot` kernel/TXM static patching + `Static`/`RestoreTrustCache`). | **Incompatible with the default tether workflow** (`dyldhook` daemon absent; `22H390` now registers resolver-verified `kernel-tfp0` (`ios18_7_12-22H390-tfp0-v1`), and both d331 profiles opt in, but no d331 device has booted with `--tfp0` yet, so runtime tfp0 remains hardware-unverified. See `docs/runs/IPHONE11_6_22H390_RUNBOOK.md` and `docs/superpowers/specs/2026-12-18-22h390-tfp0-design.md`). Because `dyldhook` (`roothider.c` `@loader_path/.jbroot` rewrite) is absent, any `@loader_path/.jbroot` linking requires real `.jbroot` symlinks on disk. | `FirmwareProfile.swift:171-178`; `IPSWManifest.swift:942,969`; `UNTETHERED_USERSPACE_REBOOT.md:146`; `libroothide` `updatelinks.sh` |
| **`EKJITLessHook` (ARM64 BVR/BCR debug regs)** | Theoretical alternative if debugged, but capped at 6 hooks (`JITLess.c:153`) and commented out in `Hook.swift:64-70`. | **Unviable as general engine**: 6-hook limit, commented out in `Hook.swift`, unverified against `22H390` `PMAP_CS` exception/debug gates. | `ellekitc/JITLess.c:140-180`; `Hook.swift:64-70,173-179` |

---

## 7. Userspace Reboot (`reboot3(RB2_USERREBOOT)`) Compatibility & Persistence

### 7.1 How Upstream `Dopamine2-roothide` Preserves `.jbroot` & Hooks Across Userspace Reboot

1. **Triggering:** `watchdoghook` (`BaseBin/watchdoghook/src/main.m:28-38`) converts `IOWatchdog` selector 2 panics to `reboot3(RB2_USERREBOOT)` (allowed in `launchdhook/src/daemon_hook.m:66-77`), or `jbctl reboot_userspace` calls `reboot3(RB2_USERREBOOT)`. Note `.jbroot-<16HEX>` keeps the **same** `jbrand` across userspace reboots (`ReRandomizeBootstrap:` only runs during cold re-jailbreak in `DOBootstrapper.m:1235-1239`).
2. **Pre-re-exec stash (`spawn_hook.c:99-149`):** Catching self-exec of `/sbin/launchd`, `launchdhook` sets `gInEarlyBoot = true`, tears down `hookd` (`hookd_provider_teardown()`), stashes kernel primitives into `/basebin/boomerang` (`boomerang_stashPrimitives()`, which uses `mach_ports_register` slot 2 on PID 1 + `BOOMERANG_PID` env), unmounts `/System/Developer` (or `/Developer`), applies `STAGED_JAILBREAK_UPDATE`, and calls orig spawn with **`environ`**—which carries `DYLD_INSERT_LIBRARIES=<JBROOT>/basebin/launchdhook.dylib` and `DOPAMINE_INITIALIZED=1` set at `launchdhook/src/main.m:213-220`.
3. **Post-re-exec recovery (`launchdhook/src/main.m:115-224`, `roothider.m:58-156`):**
   - **Self-discovery survives intact:** `dladdr(&initializer)` immediately recovers `<JBROOT>` from `<JBROOT>/basebin/launchdhook.dylib` (`main.m:117-124`) with **no** env change.
   - **iOS 19+ PID 1 SIGCONT (`roothider.m:65-73`):** Because `boomerang` calls `task_resume` (leaving `p_stat == SSTOP`), `roothide_launchd_preinit()` calls `kill(getpid(), SIGCONT)`.
   - **Volatile plist cleanup (`main.m:140-145`):** Deletes `/var/mobile/Library/Preferences/com.apple.NanoRegistry.{NRRootCommander,NRLaunchNotificationController}.volatile.plist` (which otherwise preserve cold-boot timestamps across userspace reboots and break watch daemons).
   - **Touch/Daemon hooks (`daemon_hook.m:39-65`):** Drops `com.apple.mtmergeprops.plist` (avoiding aftermarket touch-panel re-flash) and injects `<JBROOT>/basebin/LaunchDaemons/*.plist`.
   - **Re-seeding `systemhook` & trustcache (`roothider.m:105-143`):** Because `firstLoad == false`, `roothide_launchd_postinit` re-creates the kernel `unsandbox("/usr/lib", ".../systemhook-<16HEX>.dylib")` link (the in-kernel namecache entry / `launchd` state is refreshed per launchd generation), re-ensures `.fakelib/dyld` trustcache, sets `LAUNCHD_UUID` (`main.m:220`), and holds off child injection until `/usr/libexec/xpcproxy` spawns (`spawn_hook.c:191-200`).

### 7.2 How Upstream `Bootstrap-basebin` Handles Userspace Reboot

- `bsctl/usreboot.m:20-61` unlinks `/private/var/mobile/Library/MemoryMaintenance/mmaintenanced` and sends XPC `cmd=5` to `com.apple.mmaintenanced`.
- Inside `launchdhook/main.m:697-712`, self-exec of `/sbin/launchd` redirects to `jbroot("/.sysroot/sbin/launchd")` (`POSIX_SPAWN_SETEXEC`), while `xpc_hook.m:186-269` unmounts `/Developer`. Post-reboot, `com.roothide.bootstrap.startup.plist` runs `bsctl startup` (`bsctl/main.m:39-59`: alerts on `.watchdogmsg`, bootstraps `/Library/LaunchDaemons`, runs `uicache -a` unless `/.disable_auto_uicache` exists).

### 7.3 Mapping Userspace Reboot & RootHide Hygiene to Liter8

| Subsystem | Current Liter8 Mechanism | RootHide Compatibility / Gap Analysis |
| --- | --- | --- |
| **PID 1 re-exec persistence** | `patch_launchd.py` embeds weak `LC_LOAD_WEAK_DYLIB /usr/lib/lhook` into `/sbin/launchd` (with `--reclaim-metadata` on `22H390`'s 16-byte slack); `dyld` reloads `/usr/lib/lhook` across `POSIX_SPAWN_SETEXEC` without `DYLD_INSERT_LIBRARIES` or `boomerang`. | **Superior for tethered/static rootfs**: no `DYLD_INSERT_LIBRARIES` leakage on PID 1 and no runtime kernel-primitive stash needed. |
| **Early-boot gating (`kern.bootsessionuuid`)** | `lhook_session.h` validates `/var/jb/.lhook_enabled` == `kern.bootsessionuuid`. Because XNU keeps `kern.bootsessionuuid` constant across `reboot3(RB2_USERREBOOT)`, **`l8reboot.c:11-16` unlinks `.lhook_enabled` before calling `reboot3`**, then `com.jbboot` -> `l8boot` waits 20s after SpringBoard starts (`l8boot.c:78`) before re-enabling. | **Preserves parity** with Dopamine2's `gInEarlyBoot`/`xpcproxy` gate and `LAUNCHD_UUID` reset. If `.jbroot-<16HEX>` were adopted, `.lhook_enabled` & `.lhook_autoenable` must move inside `<JBROOT>/` and `/usr/lib/lhook` must resolve `<JBROOT>` dynamically via `is_jbroot_name` checksum scan once `/private/var` is mounted (and fail closed before Data mounts). |
| **Per-boot helpers (`jbboot.sh`, `l8boot`)** | `com.jbboot` runs `/bin/sh /usr/local/bin/jbboot.sh`; `l8boot` links `/private/var/tmp/bin -> /var/jb/usr/bin` and `/private/var/tmp/usr/bin -> /var/jb/usr/sbin` for Dropbear's fixed PATH (`l8boot.c:9-28,148-152`). | **Detection risk if combined with RootHide**: symlinking `/private/var/tmp/bin` into `.jbroot-<16HEX>` in world-readable `/var/tmp` immediately exposes `jbroot` to any app inspecting `/tmp` (`VarCleanRules.json:697-730` explicitly flags non-Apple `/var/tmp` entries!). Hiding `jbroot` requires avoiding `/tmp/bin` or gating SSH helper PATH links out of `/var/tmp` when detection-hiding is enabled. |
| **Blacklisting in Liter8 (`lhook.c` + `lhook.deny`)** | `lhook.c:97-112,150-195` uses **process-name (`basename`)** lists (`kHardDeny[12]` + `/var/jb/etc/lhook.deny` or `kDefaultDeny[7]`), **default-allow** for apps/daemons. `lhook.c:305-391` already **strips** its own `DYLD_INSERT_LIBRARIES` entries and `LITER8_SANDBOX_{READ,EXEC}_TOKEN` on denied spawns. | **Gap vs. RootHide**: `lhook.deny` matches binary basenames only (cannot select third-party App Store bundles by `CFBundleIdentifier` / `.app` UUID path without reading `Info.plist`, nor does Liter8 yet hook `cfprefsd`, `lsd`, `SpringBoard`, or `launchd` XPC queries to hide jailbroken apps/plists/schemes from blacklisted apps). Also note `lhook.c:470` relies on `kLoader` existing at `/var/jb/usr/lib/TweakLoader.dylib`. |

---

## 8. Actionable Engineering Takeaways for Liter8

1. **If targeting jailbreak-detection hiding (`RootHide`-style) on Liter8 (`n104ap` iOS 27 & `d331pap` `22H390`):**
   - **Adopting `.jbroot-<16HEX>` (`libroothide` model) does *not* require `dyldhook` or `kernel rw`**, **provided**: (a) all Mach-Os inside `<JBROOT>` carry physical `.jbroot` symlinks (like `Bootstrap`/`updatelinks.sh`) so `@loader_path/.jbroot/usr/lib/libroothide.dylib` resolves via stock `dyld`, and (b) `lhook` resolves `<JBROOT>` on Data mount via `is_jbroot_name` checksum scan of `/private/var/containers/Bundle/Application/` (caching once Data mounts, fast-passing before then), minting sandbox extensions (`read` + `executable`) on that resolved `<JBROOT>` instead of `/private/var/jb`.
   - **Do NOT carry over `VarClean`'s `/var/tmp` leak via `l8boot`:** Move Dropbear's PATH links or keep `/tmp/bin` opt-in behind SSH setup rather than unconditional `jbboot.sh` creation if stealth is a goal.
   - **Bundle-ID blacklist + `sysctl` (`envbuf`) parity:** Extending `lhook.c`'s `denied()` check with `getAppIdentifierFromPath` + a plist/file mapping bundle IDs (similar to `Dopamine2-roothide`'s `blacklist.m`) lets `/usr/lib/lhook` strip `DYLD_INSERT_LIBRARIES` + sandbox tokens per-app identically to `launchdhook`, with **zero kernel exploit dependencies**.
   - **Self-cleanup:** Mirror `systemhook/src/main.c:399-404` inside `lhook_init()` by calling `unsetenv("DYLD_INSERT_LIBRARIES")` (when it matches only `kSelf`/`kIcons`) and `unsetenv("LITER8_SANDBOX_READ_TOKEN")` / `unsetenv("LITER8_SANDBOX_EXEC_TOKEN")` right after `consume_grant()`, preventing apps from seeing injection tokens via `getenv()` / `NSProcessInfo.environment`.
2. **Critical PPL Constraint on A12 `22H390` (`No Runtime Code-Page Patching`):**
   - **Do not deploy `Dopamine2` `roothidehooks` (`%hookf`/`MSHookFunction`), `roothidepatch.dylib`, `Bootstrap` `prefshook`/`DobbyHook`, or C-hooking `ElleKit` tweaks onto `22H390` unless `kernel-codesign-invalid` is explicitly supported and opted in.** Every runtime `__TEXT` modification (`VM_PROT_COPY` -> `VM_PROT_EXECUTE`) or anonymous RW->RX allocation (`LHExecMemory`) fails under `22H390` PPL (`CODESIGNING / Invalid Page`).
   - Instead, any daemon isolation (`cfprefsd`, `lsd`, `SpringBoard`) or userland fixups targeted at **both** `22H390` (PPL) and `n104ap` (TXM) must use **pure-data hooking primitives**:
     - `DYLD_INTERPOSE` (`__DATA,__interpose`) for dynamically imported C/XPC/Sandbox/dyld symbols (e.g., `xpc_dictionary_create_reply`, `xpc_pipe_routine_reply`, `xpc_receive_mach_msg`, `posix_spawn` in PID 1 if imported, or static Mach-O weak loads on target daemons).
     - `method_setImplementation` / `class_replaceMethod` / `MSHookMessageEx` (modeled on `device/localauthfix/l8_hooking.h:122-164` and `ellekit` `Objective-C.swift:10-30`) for Objective-C selectors in `SpringBoard` (`XBSnapshotContainerIdentity`, `FBSApplicationLibrary`, `FBSystemService`), `lsd` (`_LSCanOpenURLManager`, `_LSDOpenClient`, `_LSQueryContext`), `cfprefsd` (`-[CFPrefsDaemon handleMessage:fromPeer:replyHandler:]`), and `runningboardd`.
   - **Note carefully:** C functions resolved internally inside `CoreFoundation` (such as `__CFPrefsGetPathForTriplet` or `_UTEnumerateTypesForTag`) **cannot** be `DYLD_INTERPOSE`d across intra-framework calls—meaning `cfprefsd`'s `CFPrefsGetPathForTriplet` and `lsd`'s `_UTEnumerateTypes*` hooks from upstream `roothidehooks` require either ObjC selector-level equivalents, `__DATA` pointer/GOT rebinds where dynamic, static binary patching at `fw provision` time, or TXM/PPL code-page support (`n104ap` only).
