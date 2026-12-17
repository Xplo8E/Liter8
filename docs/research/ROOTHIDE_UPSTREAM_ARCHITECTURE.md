# Upstream RootHide Core Architecture & `roothide` GitHub Organization Research

> Primary-source technical reference derived exclusively from the `roothide` GitHub organization repositories (`gh api`, `gh search`, and raw file inspection on `2026-12-17`). Every architectural claim cites exact `<owner/repo>@<commit-sha>:<path>:<lines>`. Gaps, HTTP 404 repository names, and binary-only artifacts without upstream source are called out explicitly.

---

## 1. Public Repositories in the `roothide` GitHub Organization

Queried via `gh api graphql` (`organization(login: "roothide").repositories(first: 100)`) and cross-checked with `gh api orgs/roothide/repos --paginate`: the organization contains **54 public repositories** in total (`totalCount = 54`).

### Requested Name Resolution & Redirects / 404s

| Requested Name | Observed GitHub Resolution | Actual Upstream Repository |
| --- | --- | --- |
| `roothide/roothide` | **HTTP 404 Not Found** | Core path/vroot runtime lives in `roothide/libroothide`; developer docs in `roothide/Developer` |
| `roothide/Dopamine2-roothide` | **GitHub Redirect** (`id=790173362`, `branch=3.x`) | `roothide/Dopamine-roothide` |
| `roothide/RootHideManager` | **HTTP 404 Not Found** | `roothide/RootHideManagerApp` |
| `roothide/Patcher` | **HTTP 404 Not Found** | `roothide/RootHidePatcher` (dynamic tweak/app patch bundles live in `roothide/DynamicPatches` and `roothide/PatchLoader`) |
| `roothide/libroot` | **HTTP 404 Not Found** | Headers in `roothide/headers` (`libroot/libroot.h`), Dopamine runtime backend in `roothide/Dopamine-roothide` (`Packages/libroot/`), prebuilt rootless static archives (`libroot.a`, `libroot_oldabi.a`) in `roothide/lib` (`iphone/rootless/`) |

### Complete Inventory (All 54 Public Repositories)

| # | Repository | Default Branch | Latest HEAD Commit SHA | Last Commit Date (UTC) | Origin / State | Description |
| ---: | --- | --- | --- | --- | --- | --- |
| 1 | `3DAppVersionSpoofer` | `main` | `76e5ea0965700aefa2b0b4205bb612c2cfb9bc2f` | `2024-06-09T10:24:05Z` | fork | spoof version right out of your 3d menu |
| 2 | `Alderis` | `main` | `46c2de65fcd546e261c4285b1c5db6a5facca3f7` | `2024-09-02T17:26:26Z` | fork | A fresh new color picker, with a gentle, fun, and dead simple user interface. |
| 3 | `AltList` | `main` | `8500ca0d98f08adbe25b129ed1944af516457c75` | `2024-10-26T08:22:31Z` | fork | A modern AppList alternative |
| 4 | `Anouk` | `main` | `16c6260ee34006cdcaa8d09a9cb163e49029dba2` | `2024-06-09T10:25:48Z` | fork | Authentication layer for the hidden album. |
| 5 | `Bootstrap` | `main` | `053072440b88c9533c43df8cdcceb693d7a78ba4` | `2026-10-12T17:48:55Z` | orig | A full featured bootstrap for iOS 15.0-17.0 A8-A17Pro & M1+M2 using roothide |
| 6 | `Bootstrap-basebin` | `main` | `7a466ed0e63cb99f3a0b020c6251801fec6f9db0` | `2026-10-12T16:11:46Z` | orig | base binaries for Bootstrap |
| 7 | `CCSupport` | `master` | `c5e6dc27d4db240104230c43a6424457d81fad95` | `2024-09-03T06:59:33Z` | fork | Support tweak for CC modules! |
| 8 | `Choicy` | `master` | `569536191a1abef62a97c14118241661b69799a0` | `2026-10-28T17:25:42Z` | fork | Advanced tweak configurator for iOS 10 and up |
| 9 | `Comet` | `main` | `4eebb34c9b39f79e8631fccabd20308fc883c8ce` | `2026-09-07T19:09:15Z` | fork | A framework for writing SwiftUI preferences in jailbreak tweaks |
| 10 | `Developer` | `main` | `c53cc199f1bab7d7ea2fd70f0a14e215b1f3461b` | `2026-05-13T15:51:44Z` | orig | document for tweak Developers |
| 11 | `Dobby` | `master` | `486ec528a2cafd45d0efbe5c8d0c963041af96cc` | `2026-10-22T17:37:52Z` | fork | a lightweight, multi-platform, multi-architecture hook framework. |
| 12 | `Dopamine-roothide` | `3.x` | `9617d75f476423fdfd33477299c8a1349eb6f375` | `2026-11-06T02:17:10Z` | fork | Open-source integration of roothide and Dopamine 3.x |
| 13 | `Dopamine1.x-roothide` | `1.x` | `cb9d8a03f0aa16f090bb783764bb93393f7908bf` | `2025-03-28T09:21:37Z` | fork, archived | *(empty)* |
| 14 | `DynamicPatches` | `main` | `bf91aee91e54ce619db3bf673982f93c843d13e7` | `2024-05-07T02:38:49Z` | orig | RootHide Dynamic Patches, tweak for tweaks (several branches, incl. `AutoPatches` @ `9142c7d1d9f578df86e891065c8d2e9f581eabe6`) |
| 15 | `ellekit` | `main` | `16e3e7ed223c24c86ca2aaab6e78ad7d8d5c1d2e` | `2026-10-23T21:44:05Z` | fork | yet another tweak injector / tweak hooking library for darwin systems |
| 16 | `FairFree` | `main` | `3e74b24da0087a8defedaa9c82ab451c75c20be2` | `2023-10-13T08:22:04Z` | orig | jailbreak any ipa and run on apple silicon M1/M2 macOS without decrypted. |
| 17 | `fishhook` | `main` | `aadc161ac3b80db07a9908851839a17ba63a9eb1` | `2021-10-12T20:51:25Z` | fork | A library that enables dynamically rebinding symbols in Mach-O binaries running on iOS. |
| 18 | `GIRRewrite` | `main` | `99c1145dc2910d4ab8fe251359f92c7656eaded0` | `2024-01-02T05:17:47Z` | fork | *(empty)* |
| 19 | `headers` | `master` | `e1132e2bbc3ca15c50e2311bcd349cb7353409e1` | `2026-11-07T12:14:40Z` | fork | Headers. Not for documents. Not the opposite of footers. |
| 20 | `launchctl` | `main` | `3281f0472792c41a7165060259064a7d172df46c` | `2026-10-31T16:17:44Z` | fork | An open source implemention of Apple's `launchctl(1)` |
| 21 | `lib` | `master` | `85e9b5b8aff11bbefc59525c64c8f55149926e56` | `2026-01-28T05:44:00Z` | fork | Linkable libraries shipped with Theos |
| 22 | `libcephei` | `roothide` | `cf72f8c64f2a3ddd74c670cfd56cf8e23e86e41f` | `2026-10-21T18:22:35Z` | fork | Useful functions for tweak developers |
| 23 | `libiosexec` | `main` | `54a0866ed9b25adf252d20b9e0366280be4e29d3` | `2024-08-28T18:59:04Z` | fork | an execve shim to allow executing shell scripts on ios |
| 24 | `libroothide` | `main` | `cb236f9cf1c5e2ac932611328998a62b4b133e33` | `2026-11-06T08:42:50Z` | orig | provide libroothide, libvroot, symredirect and roothide path apis |
| 25 | `libSandy` | `main` | `00089fd9bc3cc4c1ba9e85ec3cc8ab25791d1c2b` | `2026-06-20T07:24:38Z` | fork | Securely extend the sandbox of system processes and user applications |
| 26 | `libundirect` | `main` | `29c154903cec9dae667d2cb9d025c365cf711259` | `2024-09-03T06:23:49Z` | fork | Patchfinder and rebinder for objc_direct methods |
| 27 | `lockdown` | `main` | `eab851c7ac6b295cd418882f3270c1fde4f8cc6e` | `2026-06-19T10:39:03Z` | orig | JSC security hardening for WebContent process. Configures JavaScriptCore options to eliminate exploit primitives (addrof/fakeobj, JIT type confusion, GC UAF). |
| 28 | `macho-hash-drm` | `main` | `bdc37c6f7fadaaeca82f557906e6403fcc8d20ec` | `2024-10-17T09:51:12Z` | orig | Calculate hash of macho files for DRM (compatible with roothide) |
| 29 | `meson` | `master` | `46017e3f51234928725c06581c7c3672bd7df291` | `2024-10-15T08:47:52Z` | fork, archived | The Meson Build System |
| 30 | `MobileSubstrate` | `master` | `4f85a68daebaf7456c66e1f55184dca118022397` | `2023-04-17T02:59:42Z` | fork | libhooker OSS |
| 31 | `NewTerm` | `main` | `8935881a2f4516b9af458c4836b3c832b8c155a7` | `2025-03-07T09:04:14Z` | fork | NewTerm is a terminal emulator app with first-class iPhone, iPad, and Mac support. |
| 32 | `NotRecording` | `master` | `ab4057eda6a68d91ae06c21f3a132ab17072fbc4` | `2024-07-31T08:37:09Z` | fork | Spoof screen recording detection! |
| 33 | `oldabi-c` | `main` | `f94d7fc4700fdfed3e995f005700a8e289d4d9c8` | `2026-09-14T17:45:42Z` | fork | A compatibility shim for the legacy arm64e ABI apple removed |
| 34 | `orion` | `roothide` | `1114fc99ec9d76b91c9934d380cff8b0270046fc` | `2024-09-02T18:33:00Z` | fork | Elegant tweak development in pure Swift |
| 35 | `palehide-jbinit` | `main` | `7297f6afb744c00772d30034c03a5c8f7c00ba5c` | `2026-07-06T16:19:58Z` | orig | *(empty)* |
| 36 | `palen1x` | `roothide` | `b0c426da576352e9113372b3b3fd32e64a51c1d7` | `2026-03-05T14:35:29Z` | fork | Alpine & Debian-based distro that lets you install palera1n. |
| 37 | `Palera1n-roothide` | `main` | `a4f4365f560ec905e59df5a48be112fecf818a80` | `2026-09-08T06:57:45Z` | orig | palera1n(roothide) aka palehide for ios15.0 to ios18.99999 on arm64 devices |
| 38 | `PatchLoader` | `main` | `76dba6571d25e28f2b6dbdfb88a7e8459b1a5684` | `2026-02-04T11:00:26Z` | orig | RootHide Dynamic Patches Loader |
| 39 | `PongoOS` | `roothide` | `85906bf97d96f01cb7465a9e78aa02fb2b0c6ec6` | `2026-10-16T21:45:15Z` | fork | Fork of pongoOS for palera1n(roothide) |
| 40 | `preferenceloader` | `roothide` | `88d3795435dfb842bc70f3723fac8df976ed9c06` | `2026-09-04T13:45:10Z` | fork | Drop-in replacement for preferenceloader. |
| 41 | `Procursus-roothide` | `main` | `7dfa18ef09d18028f4e2bca01ce28c3e7e0db227` | `2026-11-09T17:48:46Z` | fork | Modern *OS Bootstrap |
| 42 | `roothide.github.io` | `main` | `6ff51f2012b268335bf30c1c29476a4315ce1aeb` | `2026-11-10T14:32:50Z` | orig | roothide temp repo |
| 43 | `RootHideManagerApp` | `main` | `50047a98fcc1da219cbf04935982ac2fb09af6fb` | `2026-11-07T17:28:51Z` | orig | RootHideManagerApp |
| 44 | `RootHidePatcher` | `master` | `80c16e08da33fecd27c0ff35777f37afd171868b` | `2026-02-25T04:26:11Z` | fork | patch rootless packages to roothide |
| 45 | `rootless-patcher` | `main` | `9afac282ee192ec7f04081bd2b3c0b405fe1231c` | `2025-04-15T13:49:10Z` | fork | A CLI rootful to rootless patcher. Utilizes a technique that does not require Xina-style symlinks. |
| 46 | `ShowTouch` | `master` | `fb7742cf3f7353ecd63220aa29a586efb2dba5e1` | `2025-02-21T06:24:46Z` | fork | A tweak to show touching events on the screen |
| 47 | `Sileo-roothide` | `main` | `36f1e2ffbe18e0e82ff48e412ee4322b6e3225c5` | `2026-11-07T18:32:43Z` | fork | A modern package manager for iOS 12 and higher. |
| 48 | `stopAutoLaunchApps` | `main` | `038be153ba6819d9d4c74eae6910774f4b00d836` | `2023-10-06T06:57:19Z` | fork, archived | *(empty)* |
| 49 | `theos` | `master` | `8405d3154af9c4521995823f3a486181af04819f2` | `2026-12-14T11:54:45Z` | fork | A cross-platform suite of tools for building and deploying software for iOS and other platforms. |
| 50 | `uikittools-ng` | `main` | `627e1eebea4d49244f8065b09d9ad93a2eef4c1e` | `2026-09-07T21:04:04Z` | fork | Next-gen uikittools for iOS 11+ (though probably will work on 9+) |
| 51 | `WhitePointModule` | `master` | `9f0fa7e71707a1e1f0eb6934eb2c2fd1e52b323a` | `2024-09-02T17:06:38Z` | fork | Control Center Module to toggle "Reduce White Point" with the ability to change the intensity |
| 52 | `XcodeAnyDebug` | `main` | `0b1666619def4c4e5d6e51ac5dfef604fae13068` | `2025-06-09T07:51:57Z` | orig | *(empty)* |
| 53 | `XPF` | `main` | `3fb4bb31a0900abfe6e8d88fc5b2df3b726b6722` | `2026-03-30T14:47:47Z` | fork | XNU Patch Finder (based on ChOma) |
| 54 | `Zebra` | `v1` | `96f7000b6c54bc1791e5cde7500c551ee8b183f6` | `2026-10-27T01:00:44Z` | fork | A Useful Package Manager for iOS |

---

## 2. Randomized `jbroot` Directory Layout & `jbrand` Rules

### 2.1 Dual-Container Layout & Ownership/Permissions

Upstream RootHide splits every installation across **two** sibling directories sharing the exact same 64-bit `jbrand` value:

1. **Primary executable root (`jbroot`):**
   - Path: `/var/containers/Bundle/Application/.jbroot-<16-UPPERCASE-HEX>`
   - Constants in `roothide/libroothide@cb236f9cf1c5e2ac932611328998a62b4b133e33:common.h:7-9`:
     ```c
     #define JB_ROOT_PREFIX ".jbroot-"
     #define JB_ROOT_PARENT "/var/containers/Bundle/Application"
     #define JB_RAND_LENGTH (sizeof(uint64_t)*sizeof(char)*2) // 16
     ```
   - Basename length: exact `8 + 16 = 24` ASCII bytes (`roothide/libroothide@cb236f9cf1c5e2ac932611328998a62b4b133e33:common.c:19`).
   - Creation mode & ownership: `mkdir(jbroot_path.fileSystemRepresentation, 0755)` and `chown(..., 0, 0)` (`roothide/Bootstrap@053072440b88c9533c43df8cdcceb693d7a78ba4:Bootstrap/bootstrap.m:186-187`; `roothide/Dopamine-roothide@9617d75f476423fdfd33477299c8a1349eb6f375:Application/Dopamine/Jailbreak/DOBootstrapper.m:1081-1082`).

2. **Secondary writable data root (`jbroot_secondary`):**
   - Path: `/var/mobile/Containers/Shared/AppGroup/.jbroot-<16-UPPERCASE-HEX>`
   - Creation mode & ownership: `mkdir(jbroot_secondary.fileSystemRepresentation, 0755)` and `chown(..., 0, 0)` (`roothide/Bootstrap@053072440b88c9533c43df8cdcceb693d7a78ba4:Bootstrap/bootstrap.m:212-214`; `roothide/Dopamine-roothide@9617d75f476423fdfd33477299c8a1349eb6f375:Application/Dopamine/Jailbreak/DOBootstrapper.m:1109-1111`).
   - Cross-directory links set up immediately after extracting `bootstrap-*.tar.zst` (`Bootstrap/bootstrap.m:216-227`; `DOBootstrapper.m:1113-1124`):
     - Move `<jbroot>/var` -> `<jbroot_secondary>/var`
     - Symlink `<jbroot>/var` -> `private/var` (relative)
     - Symlink `<jbroot>/private/var` -> `<jbroot_secondary>/var` (absolute)
     - Move `<jbroot>/tmp` -> `<jbroot_secondary>/var/tmp`
     - Symlink `<jbroot>/tmp` -> `var/tmp` (relative)
     - Symlink `<jbroot_secondary>/.jbroot` -> `<jbroot_path>` (absolute)
   - `/var/mobile/Library/Preferences` inside `jbroot`: created `0755`, owned by `501:501` (`mobile:mobile`) (`Bootstrap/bootstrap.m:245-249`; `DOBootstrapper.m:1126-1130`), and Procursus packages set `chown -R 501:501` on `$(MEMO_PREFIX)/var/mobile` (`roothide/Procursus-roothide@7dfa18ef09d18028f4e2bca01ce28c3e7e0db227:makefiles/roothide.mk:94-95`).

3. **Architectural reason for the split:**
   - **Mach-O loading restriction:** iOS blocks loading/executing Mach-O binaries inside `/var/` and `/tmp/` containers (`roothide/Developer@c53cc199f1bab7d7ea2fd70f0a14e215b1f3461b:entitlements.md:19-23`). All executables/dylibs/frameworks live under `/var/containers/Bundle/Application/.jbroot-...` outside `/var/` and `/tmp/` inside `jbroot`, while tweak mutable data lives under `<jbroot>/var/`.
   - **Sandbox extension classes:** Launchd issues distinct sandbox tokens for the two containers (`roothide/Bootstrap-basebin@7a466ed0e63cb99f3a0b020c6251801fec6f9db0:common/commlib.m:1207-1221`; `roothide/Dopamine-roothide@9617d75f476423fdfd33477299c8a1349eb6f375:BaseBin/libroothider/src/common.m:451-464`):
     - `/private/var/containers/Bundle/Application/.jbroot-%016llX/`: `com.apple.app-sandbox.read` + `com.apple.sandbox.executable`.
     - `/private/var/mobile/Containers/Shared/AppGroup/.jbroot-%016llX/`: `com.apple.app-sandbox.read-write` (when `writable` / `ext == true`) or `com.apple.app-sandbox.read`, plus `com.apple.sandbox.executable` in `Bootstrap-basebin`.
   - **Re-randomization on every jailbreak / re-bootstrap:** `ReRandomizeBootstrap` generates a fresh `new_jbrand = jbrand_new()`, renames both `.jbroot-<old>` directories via `NSFileManager moveItemAtPath:toPath:`, updates `<jbroot>/private/var` and `<jbroot_secondary>/.jbroot`, fixes `/bin/sh` & `/usr/bin/sh` symlinks with `^(?:/private)?/var/containers/Bundle/Application/\.jbroot-[0-9A-Z]{16}(/.+)$`, and runs `/usr/libexec/updatelinks.sh` (`Bootstrap/bootstrap.m:282-362`; `DOBootstrapper.m:1141-1175`).

### 2.2 `jbrand` Generation, Checksum, Constraints & Hex Case

#### Generation (`jbrand_new()`)
Identical in `roothide/Bootstrap@053072440b88c9533c43df8cdcceb693d7a78ba4:Bootstrap/utils.m:10-15` and `roothide/Dopamine-roothide@9617d75f476423fdfd33477299c8a1349eb6f375:Application/Dopamine/Jailbreak/DOBootstrapper.m:944-949`:
```c
uint64_t jbrand_new()
{
    uint64_t value = ((uint64_t)arc4random()) | ((uint64_t)arc4random())<<32;
    uint8_t check = value>>8 ^ value >> 16 ^ value>>24 ^ value>>32 ^ value>>40 ^ value>>48 ^ value>>56;
    return (value & ~0xFF) | check;
}
```
- **Bit structure:** Bits `[63:8]` (56 bits) are uniform PRNG bits from two 32-bit `arc4random()` calls; bits `[7:0]` (lowest byte) are overwritten with the 8-bit XOR checksum of the upper 7 bytes (`value>>8 ^ ... ^ value>>56`). No bitmask restricts ranges within bits `[63:8]`.
- **Zero-value edge case:** `jbrand_new()` does **not** explicitly loop to reject `value == 0` (which has $2^{-56}$ probability, since `check = 0` when upper 7 bytes are `0`). However, `roothide/libroothide@cb236f9cf1c5e2ac932611328998a62b4b133e33:init.c:39-40` explicitly checks `assert(randvalue != 0)` at runtime, and `resolve_jbrand_value()` returns `0` as its error sentinel (`common.c:36-53`), making `0x0000000000000000` invalid in practice.

#### Validation (`is_jbrand_value()`, `check_jbrand_value()`, `is_jbroot_name()`, `resolve_jbrand_value()`)
From `roothide/libroothide@cb236f9cf1c5e2ac932611328998a62b4b133e33:common.c:7-53` (and duplicated in `Bootstrap/utils.m:17-62`, `DOBootstrapper.m:958-962`):
```c
int is_jbrand_value(uint64_t value)
{
#if IGNORE_JBRAND_VERIFY // defined as 0 in common.h:11
    return 1;
#endif
   uint8_t check = value>>8 ^ value >> 16 ^ value>>24 ^ value>>32 ^ value>>40 ^ value>>48 ^ value>>56;
   return check == (uint8_t)value;
}

int is_jbroot_name(const char* name)
{
    if(strlen(name) != (sizeof(JB_ROOT_PREFIX)-1+JB_RAND_LENGTH))
        return 0; // must be exactly 24 characters (8 + 16)
    if(strncmp(name, JB_ROOT_PREFIX, sizeof(JB_ROOT_PREFIX)-1) != 0)
        return 0; // must begin with ".jbroot-"
    char* endp=NULL;
    uint64_t value = strtoull(name+sizeof(JB_ROOT_PREFIX)-1, &endp, 16);
    if(!endp || *endp!='\0')
        return 0;
    if(!is_jbrand_value(value))
        return 0;
    return 1;
}
```
- **Hex case behavior:**
  - **Formatting:** Every generator and `init.c` standardizer formats with **uppercase** zero-padded `%016llX` (`roothide/libroothide@cb236f9cf1c5e2ac932611328998a62b4b133e33:init.c:43`, `cmdtool.c:13`; `Bootstrap/bootstrap.m:325`; `DOBootstrapper.m:1222`). `DOBootstrapper.m:1236` / `Bootstrap/bootstrap.m:301` (`fixBootstrapSymlink`) regex strictly requires `[0-9A-Z]{16}`.
  - **Parsing quirks:** `strtoull(..., 16)` in `is_jbroot_name()` and `resolve_jbrand_value()` accepts both lowercase and uppercase hex digits, **and** `strtoull` permits an optional leading `+`, `-`, `0x`/`0X`, or whitespace (e.g., `"   -0x123..."` would satisfy `*endp == '\0'` if length == 16!). Runtime `init.c:43-46` re-canonicalizes any valid name back into `%016llX`.

---

## 3. Marker Files, Symlinks & Absence of `/var/jb`

### 3.1 Observed Markers & Special Files Inside `jbroot` / `jbroot_secondary`

Searched across all 54 repositories via `gh search code --owner roothide`:

| Path (relative to `jbroot` unless noted) | Owner / Writer | Semantics & Notes | Source Citation |
| --- | --- | --- | --- |
| `/.jbrand` | **Does NOT exist** | **0 hits** across all 54 repos (`gh search code --owner roothide '".jbrand"'`). Upstream does not store `jbrand` in a `.jbrand` file; it encodes it in the directory basename and recovers it via `dladdr` in `roothideinit.dylib` (`init.c:22-48`) or XPC/Mach checkin. | `roothide/libroothide@cb236f9cf1c5e2ac932611328998a62b4b133e33:init.c:19-48` |
| `/.thebootstrapped` (also copied to `<jbroot_secondary>/.thebootstrapped`) | `roothide/Bootstrap` | Marks a completed Bootstrap installation. Content is stringified `BOOTSTRAP_VERSION` (`"5"`). Checked during bootstrap and rejected by `Dopamine-roothide` to prevent mixing environments. | `roothide/Bootstrap@053072440b88c9533c43df8cdcceb693d7a78ba4:Bootstrap/bootstrap.m:270-271`; `Dopamine-roothide@9617d75f476423fdfd33477299c8a1349eb6f375:Application/Dopamine/Jailbreak/DOBootstrapper.m:1190-1194` |
| `/.bootstrapped` | Legacy `Bootstrap` (beta) | Checked for existence; if found during re-bootstrap, migrated via `moveItemAtPath:` to `/.thebootstrapped`. Also whitelisted from VarClean in `RootHideManagerApp`. | `roothide/Bootstrap@053072440b88c9533c43df8cdcceb693d7a78ba4:Bootstrap/bootstrap.m:505,534-537`; `roothide/RootHideManagerApp@50047a98fcc1da219cbf04935982ac2fb09af6fb:RootHide/VarCleanRules.json` |
| `/.installed_dopamine` | `Dopamine-roothide` | Marks a completed Dopamine-roothide installation; content is stringified `DOPAMINE_INSTALL_VERSION` (`"3"`). Checked by `Bootstrap` (`bootstrap.m:578`) to skip deleting Dopamine's `jbroot` during unbootstrap and error out in `ViewController.m`. | `roothide/Dopamine-roothide@9617d75f476423fdfd33477299c8a1349eb6f375:Application/Dopamine/Jailbreak/DOBootstrapper.m:985,1196-1199,1497`; `Bootstrap/bootstrap.m:577-579` |
| `/.installed_palera1n` | `Dopamine-roothide` | Empty marker written when `jbclient_palehide_present()` returns true; removed otherwise. | `roothide/Dopamine-roothide@9617d75f476423fdfd33477299c8a1349eb6f375:Application/Dopamine/Jailbreak/DOBootstrapper.m:1499-1503` |
| `<dir>/.jbroot` | `dpkg`/basebin/install | Relative or absolute symlink to `<jbroot>` placed in `jbroot` root (`.` -> `.`), `<jbroot_secondary>`, and every directory under `jbroot` containing a Mach-O. Deleted on package removal by `vroot_rmdir`. | `roothide/Bootstrap-basebin@7a466ed0e63cb99f3a0b020c6251801fec6f9db0:bootstrap/autosign.m:67-125,287`; `Dopamine-roothide@9617d75f476423fdfd33477299c8a1349eb6f375:BaseBin/libroothider/src/common.m:381-445`; `libroothide@cb236f9cf1c5e2ac932611328998a62b4b133e33:vroot.c:873-882` |
| `/rootfs` (`<jbroot>/rootfs`) | Bootstrap tarball / `Developer/roothide.md` | Symlink inside `jbroot` pointing to `/` (real iOS rootfs), enabling virtual-root (`libvroot`) Procursus tools to reach the host filesystem as `/rootfs/...`. | `roothide/Developer@c53cc199f1bab7d7ea2fd70f0a14e215b1f3461b:roothide.md:35-58`; `roothide/Procursus-roothide@7dfa18ef09d18028f4e2bca01ce28c3e7e0db227:Makefile:168,208` |
| `/.sysroot` | `Bootstrap-basebin` (`bsctl`) | Resigned system executables store (`RESIGNED_SYSROOT_PATH = jbroot(@"/.sysroot")`). | `roothide/Bootstrap-basebin@7a466ed0e63cb99f3a0b020c6251801fec6f9db0:bsctl/resign.h:3` |
| `/basebin/.launchctl_support` & `/basebin/.bootinfo.plist` | `Bootstrap` / `Bootstrap-basebin` | Launchdhook readiness marker and boot session metadata (`bootsession`, `bootversion`). | `Bootstrap-basebin@7a466ed0e63cb99f3a0b020c6251801fec6f9db0:launchdhook/main.m:647`; `Bootstrap@053072440b88c9533c43df8cdcceb693d7a78ba4:Bootstrap/bootstrap.m:555-556` |
| `/basebin/.version-roothide` | `Dopamine-roothide` | Version metadata read by `-[DOEnvironmentManager jailbrokenVersionRootHide]`. | `Dopamine-roothide@9617d75f476423fdfd33477299c8a1349eb6f375:Application/Dopamine/Jailbreak/DOEnvironmentManager.m:331-338` |
| `/var/mobile/.tweakenabled` & `/var/mobile/.allow_url_schemes` | `Bootstrap` | Controls tweak loading (`TweakLoader.dylib`) and URL scheme allowance in `bootstrap.c` / `prefshook.m`. | `Bootstrap@053072440b88c9533c43df8cdcceb693d7a78ba4:Bootstrap/bootstrap.m:276`; `Bootstrap-basebin@7a466ed0e63cb99f3a0b020c6251801fec6f9db0:bootstrap/bootstrap.c:668` |
| `/var/mobile/Library/RootHide/RootHideConfig.plist` | `RootHideManagerApp` / `Bootstrap-basebin` / `libroothider` | Stores per-app blacklist map (`appconfig`), `blacklistDisabled`, `spinlockFixApplied`, `whitelistMode`. Managed via `roothide_config_set_blacklist_enable()`. | `roothide/Bootstrap-basebin@7a466ed0e63cb99f3a0b020c6251801fec6f9db0:common/commlib.m:1229-1250`; `Dopamine-roothide@9617d75f476423fdfd33477299c8a1349eb6f375:BaseBin/libroothider/src/blacklist.m:75` |
| `<jbroot>/var/jb` -> `/` *(inside jbroot)* | `roothide/PatchLoader` | **Internal** compatibility symlink inside `jbroot` only (`ln -s / /var/jb` inside dpkg `postinst`, i.e., `<jbroot>/var/jb`), checked by `PatchLoader.c` (`lstat(jbroot("/var/jb"), &st)`). | `roothide/PatchLoader@76dba6571d25e28f2b6dbdfb88a7e8459b1a5684:layout/DEBIAN/postinst:1-6`, `PatchLoader.c:52-59` |

### 3.2 Absence of `/var/jb` (and `/private/var/jb`) on Real Rootfs

Upstream RootHide **actively deletes `/var/jb`** (note: on iOS `/var` is a symlink to `private/var`, so removing `/var/jb` removes `/private/var/jb`) rather than creating it:
- **`roothide/Bootstrap` (`Bootstrap/bootstrap.m:491-495`):**
  ```objc
  struct stat st;
  if(lstat("/var/jb", &st)==0) {
      //remove /var/jb to avoid incorrect library loading via @rpath
      ASSERT([fm removeItemAtPath:@"/var/jb" error:nil]);
  }
  ```
- **`roothide/Dopamine-roothide` (`DOBootstrapper.m:1249-1263`):** `@implementation DOBootstrapper(roothide)`'s `prepareBootstrapWithCompletion:` deletes `/var/jb` via `deleteSymlinkAtPath:` / `removeItemAtPath:` and never calls base Dopamine's `updateVarJbSymlink` (`DOBootstrapper.m:249-265`). Similarly, `DOEnvironmentManager.m:634-703` comments out (`/* ... */`) stock Dopamine's `isJailbreakHidden` / `setJailbreakHidden:` `/var/jb` toggling, and `DOJailbreaker.m:717-734` comments out `[self applyProtection]` / `[self createFakeLib]`.

---

## 4. `libroothide` API, Runtime `jbroot` Discovery, Caching & Error Handling

### 4.1 Exact Public Signatures (`libroothide` vs `commlib`)

Declared in `roothide/libroothide@cb236f9cf1c5e2ac932611328998a62b4b133e33:roothide.h:20-48` (and packaged into `roothide/Procursus-roothide@7dfa18ef09d18028f4e2bca01ce28c3e7e0db227:build_misc/roothide/roothide.h:20-48` & `libroothide.tbd`):

```c
// Allocating variants — caller must free() returned pointer (returns strdup(path) on fallback)
const char* rootfs_alloc(const char* path);
const char* jbroot_alloc(const char* path);
const char* jbrootat_alloc(int fd, const char* path); // NOTE: named jbrootat_alloc, NOT jbrootat()!

// Cached C API (permanent per-process pointer via cache_path)
unsigned long long jbrand(void);
const char* jbroot(const char* path); // input: jbroot-relative -> output: real rootfs path
const char* rootfs(const char* path); // input: real rootfs path -> output: jbroot-relative (or "/rootfs/...")

// Objective-C overloads (__OBJC__)
NSString* _Nonnull __attribute__((overloadable)) jbroot(NSString* _Nonnull path);
NSString* _Nonnull __attribute__((overloadable)) rootfs(NSString* _Nonnull path);

// C++ overloads (__cplusplus, outside extern "C")
std::string jbroot(std::string path);
std::string rootfs(std::string path);
```
> **Note on `jbrootat()`:** Upstream exposes `jbrootat_alloc(int fd, const char* path)` (`libroothide/roothide.h:23`), **not** a bare `jbrootat()`. (Within `vroot.c:37`, an internal macro alias `#define jbrootat_alloc(a,b,c) jbrootat_alloc(a,b)` wraps it locally.)
>
> **Note on `stub.h`:** When `THEOS_PACKAGE_SCHEME != roothide`, `<roothide.h>` falls back to `roothide/stub.h`: in `roothide/libroothide:stub.h:26-46`, `jbroot`/`rootfs` are no-op identity functions (`jbrand()` returns `0`). In `roothide/headers@e1132e2bbc3ca15c50e2311bcd349cb7353409e1:roothide/stub.h:27-45`, `jbroot*` stubs wrap `ROOT_PATH_VAR(path)` / `ROOT_PATH_NS_VAR(path)` from `<rootless.h>` so a single codebase compiles cleanly for rootful, rootless, and roothide.
>
> **Note on `roothide_config_set_blacklist_enable()`:** This function is **NOT** in `libroothide` (0 hits in `libroothide`). It belongs to `roothide/Bootstrap-basebin@7a466ed0e63cb99f3a0b020c6251801fec6f9db0:common/commlib.h` and `common/commlib.m:1229-1250`:
> ```objc
> int roothide_config_set_blacklist_enable(bool enabled);
> ```
> It ensures `jbroot(@"/var/mobile/Library/RootHide")` (`0755`, `501:501`) and atomically updates `blacklistDisabled = @(!enabled)` inside `jbroot(@"/var/mobile/Library/RootHide/RootHideConfig.plist")`. `Bootstrap-basebin/launchdhook/main.m:643` calls `roothide_config_set_blacklist_enable(true)` when launchdhook initializes, whereas `Bootstrap/bootstrap.m:548` calls `roothide_config_set_blacklist_enable(false)` prior to launchd injection.

### 4.2 Build Linkage (`Makefile`) & How `jbroot` Is Discovered at Runtime

In `roothide/libroothide@cb236f9cf1c5e2ac932611328998a62b4b133e33:Makefile:26-54` (`-arch arm64 -arch arm64e`), the library is split in two:
- **`roothideinit.dylib`** (`init.c`, `common.c`), install_name `@loader_path/.jbroot/usr/lib/roothideinit.dylib`.
- **`libroothide.dylib`** (`jbroot.cpp.o`, `jbroot.c`, `jbroot.m`, `cache.c`, `common.c`), links `roothideinit.dylib`, install_name `@loader_path/.jbroot/usr/lib/libroothide.dylib`.

**Runtime discovery mechanisms across contexts (no scanning or env vars inside `libroothide` itself):**
1. **`libroothide.dylib` / `roothideinit.dylib` (standard runtime for tweaks, Procursus tools, daemons):**
   - `roothideinit.dylib`'s constructor `_roothide_init()` calls `bootstrap()` (`init.c:19-58`):
     1. Calls `dladdr((void*)bootstrap, &di)` to retrieve `di.dli_fname` (the dynamic linker's loaded path to `roothideinit.dylib`).
     2. Asserts `di.dli_fname` ends with `"/usr/lib/roothideinit.dylib"` and truncates that suffix to obtain `jbroot`.
     3. Calls `basename_r(jbroot, bname)`, asserts `is_jbroot_name(bname)` and `randvalue = resolve_jbrand_value(bname) != 0`.
     4. Formats `jbrand` via `snprintf(..., "%016llX", randvalue)` and constructs standardized `__roothideinit_JBROOT` = `"/var/containers/Bundle/Application/.jbroot-<16X>"` (exported symbols `__roothideinit_JBRAND` and `__roothideinit_JBROOT`, `init.c:13-15,43-49`).
   - Thus `libroothide` **does not** read `JBRAND`/`JB_ROOT_PATH` environment variables (`JB_ROOT_PATH` has 0 hits in the entire `roothide` org) and **does not** scan `/var/containers/Bundle/Application` itself or perform special syscalls to locate `jbroot`.
2. **Unsandboxed Jailbreak Apps (`Bootstrap`, `Dopamine-roothide`) before/outside `roothideinit`:**
   - Scan `/var/containers/Bundle/Application/` directory entries with `is_jbroot_name()` (`find_jbroot()` in `Bootstrap/utils.m:64-85`; `DOBootstrapper.m:920-942`), caching the result inside a synchronized `static NSString *cached_jbroot`.
3. **Dopamine `dyldhook`, `launchdhook`, and `systemhook`:**
   - Every spawned process checks in via Mach (`dyldhook_perform_checkin()` -> `jbclient_mach_process_checkin()`, `Dopamine-roothide/BaseBin/dyldhook/src/main.c:51-76`), receiving `jbRootPath`, `bootUUID`, and tokenized sandbox extensions before dyld finishes initialization (`__DATA,__jbinfo`).
   - `dyldhook/src/roothider.c:12-39` hooks `dyld4::Loader::expandAtLoaderPath` so `@loader_path/.jbroot/...` resolves directly to `<jbinfo_get_jbroot()>/...` in memory (obviating on-disk `.jbroot` symlinks when dyld patch is active).
   - `systemhook` (`BaseBin/systemhook/src/roothider_main.c:620-630`) additionally calls `dlopen(JBROOT_PATH("/usr/lib/roothideinit.dylib"), RTLD_NOW)` (and `Bootstrap-basebin/bootstrap/bootstrap.c:587` similarly `dlopen(jbroot("/usr/lib/roothideinit.dylib"), RTLD_NOW)`) so all in-process `libroothide` consumers resolve `__roothideinit_JBROOT`.

### 4.3 Path Translation, Caching & Error Handling (`jbroot.c`, `cache.c`)

- **Forward translation (`jbrootat_alloc` / `jbroot_alloc` / `jbroot`, `jbroot.c:24-201,322-334`):**
  1. Empty/null paths return early (`NULL` or `strdup(path)`).
  2. Component-wise normalization (`__private_jbrootat_alloc`): tracks `..` via `fstatat`. If the current directory matches `JBROOT` (`st_dev`/`st_ino`), `..` is clamped to `.` so paths cannot escape `jbroot` (`jbroot.c:112-116`). If the current directory matches host `/` (`rootst`), `..` collapses back to jbroot `/` (`jbroot.c:117-123`).
  3. Relative paths are returned directly without prepending `JBROOT` (`jbroot.c:164`).
  4. Normalized absolute paths starting with `"/rootfs"` strip `"/rootfs"` (`"/rootfs/etc"` -> `"/etc"`, `"/rootfs"` -> `"/"`, `jbroot.c:167-184`); all other absolute paths have `JBROOT` prepended (`jbroot.c:186-190`).
- **Reverse translation (`rootfs_alloc` / `rootfs`, `jbroot.c:204-318,351-363`):**
  1. Walks path components checking `is_jbroot_name(next_token)`. When matched inside a directory whose `st_dev`/`st_ino` equals `/var/containers/Bundle/Application` (`JB_ROOT_PARENT`), resets `resolved` to `"/"` and sets `jbroot_based = 1` (`jbroot.c:270-285`).
  2. If `jbroot_based == 0 && path[0] == '/'`, prepends `"/rootfs"` (`jbroot.c:305-309`).
- **Caching (`cache.c:5-55`):**
  - Separate `static struct cache_path cache;` instances in `jbroot()` and `rootfs()`.
  - Thread-safe lazy initialization (`static pthread_mutex_t initlock`) + per-cache `pthread_mutex_t lock`.
  - Linear scan (`strcmp(path, cache->array[i])`) over a dynamically allocated `const char**` array starting at `CACHE_INIT_SIZE = 100` (`cache.h:4`) and doubling in capacity when full; entries are `strdup`-ed and kept for the lifetime of the process (never freed).
- **Error handling:**
  - Fatal `assert()` on environment invariants in `init.c` (`dladdr`, suffix match, `is_jbroot_name`, `randvalue != 0`) and `jbroot.c:38,41,99,216` (`stat(JBROOT)`, `stat("/")`, `open(JBROOT)`, `stat(JB_ROOT_PARENT)`).
  - Returns `NULL` with `errno = ENAMETOOLONG` when `PATH_MAX` is exceeded in `__private_*`; `jbrootat_alloc`/`rootfs_alloc` fall back to `strdup(path)` if `__private_*` returns `NULL`.

---

## 5. `libroot` RootHide Backend & Rootless Compatibility Layer

Upstream supports rootless `libroot` tweaks through two completely distinct mechanisms (compile-time redirection vs. binary patching):

1. **Compile-time via `roothide/headers` (`THEOS_PACKAGE_SCHEME=roothide`):**
   - `roothide/headers@e1132e2bbc3ca15c50e2311bcd349cb7353409e1:libroot.h:1-5` explicitly **forbids** including `<libroot.h>` directly when building for RootHide (`#error "Please upgrade to the roothide APIs..."`).
   - `roothide/headers@e1132e2bbc3ca15c50e2311bcd349cb7353409e1:rootless.h:1-2` intercepts `#include <rootless.h>` when `THEOS_PACKAGE_SCHEME_ROOTHIDE` is defined and includes `<rootless-compat.h>` instead.
   - `roothide/headers@e1132e2bbc3ca15c50e2311bcd349cb7353409e1:rootless-compat.h:1-33`: emits a compiler warning (`"You're building roothide package with leagy rootless.h..."`), includes `<roothide.h>`, and defines:
     - `ROOT_PATH(path)`, `ROOT_PATH_NS(path)`, `ROOT_PATH_VAR(path)`, `ROOT_PATH_NS_VAR(path)`, `JBROOT_PATH(path)`, `JBROOT_PATH_CSTRING(path)`, `JBROOT_PATH_NSSTRING(path)` -> `jbroot(path)`.
     - `ROOTFS_PATH*`, `jbrand()`, `rootfs()` -> compile-time `#error` (`__UNSUPPORTED_MACRO` / `__INCOMPATIBLE_API`).
   - **Macro name verification (`ROOT_PATH_C`):** `ROOT_PATH_C` does **not** exist in any repository in the `roothide` org (`gh search code --owner roothide ROOT_PATH_C` -> 0 hits). In `headers/rootless.h:15-19` & `headers/libroot/libroot.h:22-70`, the C string macros are `ROOT_PATH(cPath)`, `ROOT_PATH_VAR(cPath)`, and `JBROOT_PATH_CSTRING(path)` (and `ROOT_PATH_NS*` / `JBROOT_PATH_NSSTRING` for ObjC).
   - **Symbol visibility caveat for `libroot_dyn_get_jbroot_prefix`:** Declared in `headers/libroot/libroot.h:5-13` with hidden visibility (`_Pragma("GCC visibility push(hidden)")`). Only prebuilt static archives (`iphone/rootless/libroot.a`, `iphone/rootless/libroot_oldabi.a`) exist in `roothide/lib@85e9b5b8aff11bbefc59525c64c8f55149926e56` (`lib/iphone/roothide/` has `libroothide.tbd` and no `libroot.a`); no source implementation for `libroot.a` is hosted in the `roothide` org.

2. **Runtime `libroot.dylib` in `Dopamine-roothide` (`Packages/libroot`):**
   - Built in `roothide/Dopamine-roothide@9617d75f476423fdfd33477299c8a1349eb6f375:Packages/libroot/Makefile:1-28` (`libroot.dylib` packaged initially at `.package/var/jb/usr/lib/libroot.dylib` in `libroot.deb`), and explicitly extracted by `DOBootstrapper.m:1481-1488` into **`jbrootPrefix(@"/usr/lib/libroot.dylib")`**.
   - Implementation in `Packages/libroot/src/paths.c:3-16`:
     - `libroot_get_root_prefix()` -> `""`
     - `libroot_get_jbroot_prefix()` -> `jbclient_get_jbroot()` (`BaseBin/libjailbreak/src/jbclient_xpc.c:91-109`), which queries launchd's `jbserver` via XPC (`JBS_DOMAIN_SYSTEMWIDE`, action `JBS_SYSTEMWIDE_GET_JBROOT`, cached via `dispatch_once`), where launchd replies with `jbinfo(rootPath)` (`BaseBin/launchdhook/src/jbserver/jbdomain_systemwide.c:90-94`).
     - `libroot_get_boot_uuid()` -> `jbclient_get_boot_uuid()`.
   - Note on `libroot.a` static glue: `libroot_dyn_get_jbroot_prefix()` (along with `libroot_dyn_get_root_prefix()`, `libroot_dyn_rootfspath()`, `libroot_dyn_jbrootpath()`) is declared in `headers/libroot/libroot.h:7-11` as a hidden static-archive helper. Because `roothide/lib` only hosts prebuilt static binaries (`iphone/rootless/libroot.a`, `libroot_oldabi.a`) without C source, the internal lookup sequence inside `libroot.a` (e.g., whether/how it `dlopen`s `libroot.dylib`) was not verified from source; however, for runtime string/library compatibility under `RootHidePatcher`, `patch.sh:266-278` rewrites `LC_RPATH`/`LC_LOAD_DYLIB` `/var/jb/*` references to `@loader_path/.jbroot/*`, and `AutoPatches` (section 5.3) rewrites hardcoded `/var/jb` paths (such as `/var/jb/usr/lib/libroot.dylib` if probed) to `jbroot(...)` at image load time.

3. **Runtime dynamic rewriting for hardcoded `/var/jb` paths (`PatchLoader` + `DynamicPatches@AutoPatches`):**
   - `roothide/PatchLoader@76dba6571d25e28f2b6dbdfb88a7e8459b1a5684:PatchLoader.c:43-136` is loaded early (`roothidepatch.dylib`, loaded in `Bootstrap-basebin/bootstrap/bootstrap.c:598` and `Dopamine-roothide/BaseBin/systemhook/src/roothider_main.c:666`), checks `<imagePath>.roothidepatch` on disk via `lstat`, and invokes its exported `InitPatches(path, header, slide)` after asserting `PLRequiredJIT() == 0`.
   - `roothide/DynamicPatches@9142c7d1d9f578df86e891065c8d2e9f581eabe6:Patches.cpp` (`AutoPatches.dylib`, package `rootless-compat`) scans `__TEXT,__cstring` for `"/var/jb"`, patches `__cfstring` structs (`DobbyCodePatch`), instruments `ADR` / `ADRP+ADD` references in `__TEXT,__text` (`DobbyInstrument`), and hooks C/Swift APIs (`access`, `fopen`, `readlink`, Swift `$sSS6appendyySSF`) via `DobbyImportTableReplace` to call `jbroot()`.

---

## 6. RootHide Bootstrap vs. Standard Rootless

### Summary Comparison

| Dimension | Standard Rootless (Procursus) | Upstream RootHide (`Procursus-roothide`, `theos`, `libroothide`, `RootHidePatcher`) |
| --- | --- | --- |
| **Install prefix (`MEMO_PREFIX`)** | `/var/jb` (`Makefile:149,189`) | `""` (empty; `Makefile:169,209`), rooted inside randomized `.jbroot-<16X>` |
| **Dpkg `Architecture` (`DEB_ARCH`)** | `iphoneos-arm64` (arm64) / `iphoneos-arm64e` (arm64e) (`Makefile:142,182`) | **Unified `iphoneos-arm64e`** for both `iphoneos-arm64-roothide` and `iphoneos-arm64e-roothide` (`Makefile:162,202`; `theos/vendor/mod/roothide/package/deb.mk:1-3`; `makefiles/dpkg.mk:26` maps `base-bsd-darwin-arm64` -> `$(DEB_ARCH)`) |
| **Link prefix (`MEMO_LINK_PREFIX`) / `install_name` & `LC_RPATH`** | `/var/jb` (`-install_name /var/jb/usr/lib/...`, `-rpath /var/jb/usr/lib`) | **`@loader_path/.jbroot`** (`Makefile:172,212`; `theos/vendor/mod/roothide/instance/{framework,library}.mk`) e.g. `@loader_path/.jbroot/usr/lib/libfoo.dylib` & `LC_RPATH @loader_path/.jbroot/usr/lib` (`Makefile:933-934`) |
| **Host rootfs access (`MEMO_ROOTFS`)** | `""` (direct `/var`, `/etc`, `/System`, `/usr`) | **`/rootfs`** (`Makefile:168,208`), resolved by `libvroot` + `symredirect` + rootfs mirror symlinks |
| **C/POSIX file syscall translation** | Direct stock `libSystem` imports | **`symredirect` + `libvrootapi.dylib` (`libvroot`)**: `AFTER_BUILD` runs `symredirect $$file` (`Makefile:944-945`) rewriting system `/usr/lib/*` & `/System/*` file-API imports to `@loader_path/.jbroot/usr/lib/libvrootapi.dylib`, whose `vroot_*` wrappers map paths through `jbroot_alloc()` / `jbrootat_alloc()` (`libroothide/symredirect.cpp:51,81-104`, `vroot.c:38-272`). Selected host resources are mirrored as symlinks to `/rootfs/...` (`makefiles/roothide.mk:31-62`, `Developer/filemirror.md:8-22`). |
| **Package conversion (`RootHidePatcher`)** | Native `.deb` with `/var/jb/...` payload | Rejects Procursus/incompatible core pkgs (`patch.sh:83-99`). Moves `/var/jb/*` -> `/`, other files -> `/rootfs/` (`220-229`). Rewrites `LC_RPATH` & `LC_LOAD_DYLIB` `/var/jb/*` -> `@loader_path/.jbroot/*` (`266-278`), re-signs (`roothide.entitlements` on executables), rewrites scripts & `LaunchDaemons`/`libSandy` plists (`291-339`), rewrites `iphoneos-arm`/`iphoneos-arm64` -> `iphoneos-arm64e` (`175,358`), and optionally links `.roothidepatch` -> `AutoPatches.dylib` with `Pre-Depends: rootless-compat(>= 0.9)` (`288-290,361-375`). |

### Key Mechanism Details

1. **`theos` (`roothide/theos@8405d3154af9c4521995823f3a486181af04819f2`):**
   - `vendor/mod/roothide/instance/framework.mk:1`: `-dynamiclib -install_name "@loader_path/.jbroot$(LOCAL_INSTALL_PATH)/$(_LOCAL_INSTANCE_TARGET)"`
   - `vendor/mod/roothide/instance/library.mk:2`: `-install_name "@loader_path/.jbroot$(LOCAL_INSTALL_PATH)/$(THEOS_CURRENT_INSTANCE)$(TARGET_LIB_EXT)"`
   - `vendor/mod/roothide/instance/rules.mk:1-5`: warns if modules are disabled without `-lroothide` / `-weak-lroothide` in `LDFLAGS`.
   - `vendor/mod/roothide/package/deb.mk:1-3`: forces `THEOS_PACKAGE_ARCH := iphoneos-arm64e`.
2. **`Procursus-roothide` (`roothide/Procursus-roothide@7dfa18ef09d18028f4e2bca01ce28c3e7e0db227`):**
   - `Makefile:159-218`: sets `MEMO_ARCH=arm64` for `iphoneos-arm64-roothide` and `arm64e` for `iphoneos-arm64e-roothide`, but **both** produce `DEB_ARCH := iphoneos-arm64e` so one apt suite (`iphoneos-arm64e/<cfver>`) serves all RootHide devices, with `MEMO_PREFIX ?= ` (empty) and `MEMO_ROOTFS ?= /rootfs`.
   - `Makefile:914-949` (`AFTER_BUILD`): rewrites internal library IDs (`@rpath/<basename>`), adds `-add_rpath @loader_path/.jbroot/usr/lib` and `@loader_path/.jbroot/usr/lib/local` (when `MEMO_ALT_PREFIX=/local`), and invokes `symredirect $$file` unless `novroot` is passed (as in `makefiles/roothide.mk:81` for `roothide` core itself).
   - `Makefile:1713-1715`: rewrites SDK headers (`pwd.h`, `grp.h`, `paths.h`) replacing `"/var`, `"/tmp`, `/usr`, `"/bin`, `"/sbin`, `/etc` with `$(MEMO_PREFIX)...` and adding `$(MEMO_ROOTFS)/...` to default `PATH`s (`_PATH_DEFPATH`).
   - `Bootstrap-basebin/bootstrap/autosign.m:67-125,184,193-218,266,287` (`dpkghook_new_close` -> `autosign()` -> `ensure_jbroot_symlink()`, plus `dpkghook_new_execvp` -> `ensure_jbroot_symlink()`): maintains `<dir>/.jbroot` symlinks in every Mach-O directory inside `jbroot` whenever packages are installed, while `libroothide/vroot.c:873-882` unlinks stale `/.jbroot` symlinks during `rmdir` on package removal (`Procursus-roothide` also carries `build_patch/dpkg/extrainst.diff` for `extrainst_` maintainer scripts). On `Dopamine-roothide`, `dyldhook` resolves `@loader_path/.jbroot` in-memory via Mach checkin (`dyldhook/src/roothider.c:20-39`), while `ensure_jbroot_symlink()` (`BaseBin/libroothider/src/common.m:381-445`) still keeps on-disk `.jbroot` symlinks in sync when fallback/unhooked loading occurs.
