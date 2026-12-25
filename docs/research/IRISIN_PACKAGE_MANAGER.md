# Irisin (`Lakr233/Irisin`) Package Manager Research for Liter8 Integration

> **Verification status:** Host static, archive, Mach-O, entitlement, and upstream source inspection completed against `Lakr233/Irisin` release `v5.1.11` (`2026-12-16`) and Liter8's `device/` + resolver trees. **On-device runtime behavior (AMFI acceptance of all Irisin entitlements under A13 iOS 27 TXM and A12 `22H390` PPL, LaunchServices registration via `IcliKit`, and `irisind` XPC activation after userspace/cold reboot) is unverified until hardware-tested.**

## 1. Upstream Repository & Release Metadata (`v5.1.11`)

- **Repository:** `https://github.com/Lakr233/Irisin`
- **Default branch:** `main-4.0`
- **License:** MIT (`Copyright (c) 2026 OwnGoal Studio`)
- **Latest release (GitHub Releases API `releases/latest`):** `v5.1.11` (`Irisin 5.1.11`)
- **Published timestamp:** `2026-12-16T11:28:35Z` (`prerelease: false`, `draft: false`)
- **Release format:** Upstream distributes **separate `.deb` archives per bootstrap architecture** (`iphoneos-arm64` for rootless, `iphoneos-arm64e` for RootHide, and `appletvos-arm64e` for Apple TV RootHide), plus debug symbols (`dSYMs.zip`) and `SHA256SUMS`. There is **no `.ipa`** and **no single universal iOS `.deb`**.

### Release Assets (`v5.1.11`)

Every SHA-256 below matches both the GitHub Releases API `digest` field, upstream `SHA256SUMS`, and local verification via Python `hashlib.sha256` (for the downloaded assets):

| Asset | Size (bytes) | SHA-256 | Download URL |
| --- | ---: | --- | --- |
| `wiki.qaq.irisin_5.1.11_iphoneos-arm64.deb` | 5,232,192 | `46d8bc6d341799fbb62946481801cf091483d35e7ac4451c40f8d960e64308db` | `https://github.com/Lakr233/Irisin/releases/download/v5.1.11/wiki.qaq.irisin_5.1.11_iphoneos-arm64.deb` |
| `wiki.qaq.irisin_5.1.11_iphoneos-arm64e.deb` | 5,232,736 | `fc2ab90a57c713dae973bad016fd172b03c3637b37f3f70c309aefad24451740` | `https://github.com/Lakr233/Irisin/releases/download/v5.1.11/wiki.qaq.irisin_5.1.11_iphoneos-arm64e.deb` |
| `wiki.qaq.irisin_5.1.11_appletvos-arm64e.deb` | 3,412,932 | `a231c121c73a8e1e8fdd169fd4d2f7621f6c202e04dc31e5d2fe3311c6d8e55a` | `https://github.com/Lakr233/Irisin/releases/download/v5.1.11/wiki.qaq.irisin_5.1.11_appletvos-arm64e.deb` |
| `Irisin_5.1.11_dSYMs.zip` | 27,782,971 | `b6349bcbe28b34c46d610fcf2fa721cef4d4154d85321551d3fecc7cfd573f83` | `https://github.com/Lakr233/Irisin/releases/download/v5.1.11/Irisin_5.1.11_dSYMs.zip` |
| `SHA256SUMS` | 417 | `2b8b97ea6309cd0a141e780ef05a08f041d68471f0168571dcdc45fa055fca5c` | `https://github.com/Lakr233/Irisin/releases/download/v5.1.11/SHA256SUMS` |

Recent upstream release cadence shows the same 5-asset layout across `v5.1.4` (`2026-10-30`) through `v5.1.11` (`2026-12-16`). Release `5.1.11` specifically bumps `Litext` to `3.8.3` (hover hit-testing fix) and aligns `MarkdownView` (`4.9.4`) without changing interfaces or installer behavior (`Documentation/Releases/5.1.11.md`).

---

## 2. `.deb` Container & Control Metadata (`v5.1.11`)

### `ar` Archive Structure

- **`wiki.qaq.irisin_5.1.11_iphoneos-arm64.deb`** (`rootless`):
  - `debian-binary` (4 B)
  - `control.tar.xz` (2,268 B)
  - `data.tar.xz` (5,229,732 B)
- **`wiki.qaq.irisin_5.1.11_iphoneos-arm64e.deb`** (`roothide`):
  - `debian-binary` (4 B)
  - `control.tar.xz` (2,268 B)
  - `data.tar.xz` (5,230,276 B)

### `DEBIAN/control`

Both `.deb`s share the same `DEBIAN/control` structure (`Package: wiki.qaq.irisin`, `Version: 5.1.11`), differing only in `Architecture:` and `Description:` flavor wording:

| Field | `iphoneos-arm64.deb` (Rootless) | `iphoneos-arm64e.deb` (RootHide) |
| --- | --- | --- |
| `Package` | `wiki.qaq.irisin` | `wiki.qaq.irisin` |
| `Name` | `Irisin` | `Irisin` |
| `Version` | `5.1.11` | `5.1.11` |
| `Architecture` | `iphoneos-arm64` | `iphoneos-arm64e` |
| `Section` | `Applications` | `Applications` |
| `Priority` | `optional` | `optional` |
| `Depends` | `firmware (>= 15.0)` | `firmware (>= 15.0)` |
| `Provides` / `Conflicts` / `Replaces` | *(none)* | *(none)* |
| `Installed-Size` | `20968` (KiB) | `20968` (KiB) |
| `Maintainer` / `Author` | `OwnGoal Studio <no-reply@owngoal.dev>` | `OwnGoal Studio <no-reply@owngoal.dev>` |
| `Homepage` | `https://github.com/Lakr233/Irisin` | `https://github.com/Lakr233/Irisin` |
| `Description` (line 1) | `Modern package manager for rootless custom firmware` | `Modern package manager for roothide custom firmware` |

Notice what is **absent** from `Depends`: no `uikittools`, no `launchctl`, and no `libroot` / `roothide` runtime dependency (`Scripts/verify-deb.sh` explicitly fails the upstream build if `uikittools` or `launchctl` appears in `Depends`). Also notice `Provides:` is **absent** (important for `essential` dependency interaction; see Section 6).

### Maintainer Scripts (`DEBIAN/postinst`, `DEBIAN/prerm`)

Only `postinst` and `prerm` exist (`0755`, no `preinst` or `postrm`), and `Scripts/package-deb.sh` substitutes `@PREFIX@` as `/var/jb` (`iphoneos-arm64`) or empty string `""` (`iphoneos-arm64e`, relying on RootHide `dpkg` relocation / vroot):

1. **`DEBIAN/postinst`:**
   - Creates `/var/mobile`, `/var/mobile/Documents`, and `/var/mobile/Documents/wiki.qaq.irisin` non-symlinks (`0755`, `chown -h 501:501`) step-by-step (`mobile_dir()`), and repairs root-owned `/var/mobile/Documents` back to `501:501`.
   - Sets `helper=@PREFIX@/usr/libexec/irisin-install` (`/var/jb/usr/libexec/irisin-install` or `/usr/libexec/irisin-install`) and runs:
     - `echo '{"bootstrapIrisinDaemon":{}}' | "$helper" >/dev/null`
     - Unless `IRISIN_INSTALLER_VERSION` is non-empty (set when Irisin updates itself): `echo '{"rebuildIconCache":{}}' | "$helper" >/dev/null`
   - Never invokes `launchctl` or `uicache`; does everything through `irisin-install` (`IcliKit`).
2. **`DEBIAN/prerm`:**
   - On `remove` or `deconfigure`, runs `echo '{"bootoutIrisinDaemon":{}}' | "$helper" >/dev/null || true`. Leaves LaunchServices cleanup to `InstallerRunner` or external package managers.

---

## 3. Payload Layout, `Info.plist`, and Embedded Plists

### Installed File Layout

Every directory/file in `data.tar.xz` is owned by `root/root` (`0/0` in tar), `0755` for executables and directories, `0644` for resources and plists. All paths live under `/var/jb/` in `iphoneos-arm64.deb`, and at root `/` (for dpkg vroot relocation into `.jbroot-<16hex>`) in `iphoneos-arm64e.deb`:

- `<prefix>/Applications/irisin.app/` *(lowercase `irisin.app`)*
  - `irisin` (main executable, `0755`, 8,680,160 B)
  - `Info.plist`, `PkgInfo`, `Assets.car`, `AppIcon60x60@2x.png`, `AppIcon76x76@2x~ipad.png`, `Licenses.json`
  - `default-list-managed.plist` (empty array `[]`, 822 B)
  - `default-list-iphoneos-arm64.plist` (1,731 B, `arm64` deb only) **or** `default-list-iphoneos-arm64e.plist` (1,157 B, `arm64e` deb only)
  - `Settings.bundle/` (`Root.plist` with `ResetOnNextLaunch` boolean toggle, plus 20 `.lproj`)
  - `WebUI/` (`index.html`, `app.js`, `app.css`, `icon-dark.png`, `icon-light.png`)
  - 20 app `.lproj` directories + SPM resource bundles (`AlertController_AlertController.bundle`, `Litext_Litext.bundle`, `SDWebImage_SDWebImage.bundle`, `SnapKit_SnapKit.bundle`)
  - `Frameworks/`
    - `WCDBSwift.framework/` (`WCDBSwift`, `Info.plist`)
    - `CLibSolv.framework/` (`CLibSolv`, `Info.plist`) — empty Mach-O stub (`no symbols`; see Section 4)
    - `libarchive.framework/` (`libarchive`, `Info.plist`) — empty Mach-O stub (`no symbols`; see Section 4)
    - `libswiftCompatibilitySpan.dylib` (138,176 B)
  - **Notably absent:** `_CodeSignature/` and `embedded.mobileprovision` (deleted by `Scripts/package-deb.sh`) and **no root helper executable inside `irisin.app`**.
- `<prefix>/Library/LaunchDaemons/wiki.qaq.irisind.plist` (`0644`)
- `<prefix>/usr/libexec/irisind` (`0755`, 487,376 B)
- `<prefix>/usr/libexec/irisin-install` (`0755`, 2,305,536 B)
- `<prefix>/usr/bin/irisin-cli` (`0755`, 4,388,560 B)

### `Applications/irisin.app/Info.plist`

Across `arm64` and `arm64e`, the **only** key differing in `Info.plist` is `IrisinCurrentArchitecture` (`iphoneos-arm64` vs `iphoneos-arm64e`). Key values verified from both `.deb`s:

- `CFBundleIdentifier`: `wiki.qaq.irisin`
- `CFBundleExecutable`: `irisin`
- `CFBundleName`: `Irisin`, `CFBundleDisplayName`: `Irisin`
- `CFBundleShortVersionString`: `5.1.11`, `CFBundleVersion`: `243`
- `MinimumOSVersion`: `15.0`, `UIRequiredDeviceCapabilities`: `['arm64']`
- Build SDK metadata: `DTSDKName`: `iphoneos27.1`, `DTPlatformVersion`: `27.1`, `DTXcode`: `2710`
- `CFBundleURLTypes`: `[{ CFBundleTypeRole: 'Editor', CFBundleURLName: 'wiki.qaq.irisin', CFBundleURLSchemes: ['irisin'] }]`
- `LSApplicationQueriesSchemes`: `['fila']`
- `CFBundleDocumentTypes` / UTIs: opens `org.debian.deb-archive` (`.deb`), plus exported owner types `wiki.qaq.irisin.repository-list` (`.irisinrepos`) and `wiki.qaq.irisin.repository` (`.irisinrepo`).
- `NSFaceIDUsageDescription`: `'Irisin uses Face ID to verify that you own this device before it changes packages.'`
- `NSAppTransportSecurity`: `{'NSAllowsArbitraryLoads': True}`
- `IrisinCurrentArchitecture`: `'iphoneos-arm64'` (`arm64` deb) or `'iphoneos-arm64e'` (`arm64e` deb). Read by `PackagedArchitecture` at startup: if it mismatches the runtime-detected bootstrap (`iphoneos-arm64` vs `iphoneos-arm64e`), Irisin refuses setup via `PackagedArchitecture.incompatibilityMessage`.

### LaunchDaemon & Default Repository Plists

- **`Library/LaunchDaemons/wiki.qaq.irisind.plist`:**
  - `Label`: `wiki.qaq.irisind`
  - `ProgramArguments`: `['/var/jb/usr/libexec/irisind']` (`arm64`) or `['/usr/libexec/irisind']` (`arm64e`)
  - `UserName`: `root`, `ProcessType`: `Background`, `Umask`: `18` (`0022`)
  - `MachServices`: `{'wiki.qaq.irisin.service': True}`
  - `AbandonProcessGroup`: `True`
  - `EnvironmentVariables`: `{'DISABLE_TWEAKS': '1'}`
  - *(When `irisin-install` executes `bootstrapIrisinDaemon`, `LaunchDaemon.preparePlist` rewrites `ProgramArguments` to `[resolvedExecutable]` and sets `__Patched: true` so RootHide `launchctl` relocation strips old roots correctly.)*
- **`default-list-iphoneos-arm64.plist`** (Rootless onboarding recommendations):
  - `deb https://apt.procurs.us 1800 main` (`<=15`), `1900` (`16`), `2000` (`17`), `3000` (`>=18`)
  - `https://havoc.app`, `https://repo.chariz.com`, `deb http://apt.thebigboss.org/repofiles/cydia stable main`, `https://ellekit.space`, `https://apt.owngoal.dev`
  - *(Note for Liter8 iOS 27: `default-list-iphoneos-arm64.plist` selects `apt.procurs.us 3000 main` for `majorVersion >= 18`, whereas Liter8 provisions `device/bootstrap_1900.tar.zst` (`suite 1900`); see Section 7 regarding `default-list-managed.plist`.)*
- **`default-list-iphoneos-arm64e.plist`** (RootHide onboarding recommendations):
  - `deb https://roothide.github.io/procursus iphoneos-arm64e/1800 main` (`<=15`), `deb https://stripe.owngoal.dev 1900 main` (`>=16`), `https://apt.owngoal.dev`
- **`default-list-managed.plist`:** Ships empty (`[]`). Per `IrisinShared/Services/Common/RecommendedRepositories.swift` (`RecommendedRepositories.lines`), if a custom firmware populates `default-list-managed.plist` with valid entries, it overrides `default-list-<architecture>.plist`.

---

## 4. Mach-O Binaries, Linkages, Code Signing & Entitlements

### Mach-O Inventory (SHA-256 Identical Across `arm64` and `arm64e` Debs)

All 8 Mach-O files in `iphoneos-arm64.deb` and `iphoneos-arm64e.deb` are **byte-for-byte identical**:

| Path (under prefix) | Size (B) | SHA-256 | Arch / Format | `minos` / `sdk` | CodeSign `Identifier` / `CDHash` (SHA-256) / Flags | Ent. count |
| --- | ---: | --- | --- | --- | --- | ---: |
| `Applications/irisin.app/irisin` | 8,680,160 | `8886709019687d7f0018a081af8139f22affd9c4ee230537b5ae0dabb5c7f370` | thin `arm64` exec | `15.0` / `27.1` | `irisin` / `80d8e5a96b8d160f1f0308407e806cb0fa52ae94` / `0x2(adhoc)` | 25 |
| `usr/libexec/irisind` | 487,376 | `b42392b8709831e6846342ae4dc0b49633757fb39b56d0ab604910f5b087d293` | thin `arm64` exec | `15.0` / `27.1` | `irisind` / `88b5b0b50b7c3ada7acb2144f41363598e4006b4` / `0x2(adhoc)` | 4 |
| `usr/libexec/irisin-install` | 2,305,536 | `efe6ae81f8bfcc1a559fa8b43d9758674f980be23dfceda13879b64633508ccf` | thin `arm64` exec | `15.0` / `27.1` | `irisin-install` / `22f2b05c9d08ae9e1b43eb3d610658c2bb036d8f` / `0x2(adhoc)` | 143 |
| `usr/bin/irisin-cli` | 4,388,560 | `5d13fa2f77983cab89839d5d40b581720adef5572edd2635611e65dd601fecef` | thin `arm64` exec | `15.0` / `27.1` | `irisin-cli` / `79a15f45b3dca92b91a7c8152237fe3eaba36dee` / `0x2(adhoc)` | 8 |
| `.../Frameworks/WCDBSwift.framework/WCDBSwift` | 3,156,528 | `1226ef5b0ac413279f5b25805ed620fb13ccffe5aaa25122c2ba76d773e38ef0` | thin `arm64` dylib | `12.0` / `26.5` | `WCDBSwift` / `3d2b5cc8cb04bd0b9909e51ed88dea830bca4df9` / `0x2(adhoc)` | 0 |
| `.../Frameworks/CLibSolv.framework/CLibSolv` | 33,536 | `71f5b619fdbd2cf33c7f26a1e3aca916d526e20930dfe8898fa5c381312a1e55` | 1-arch fat `[arm64]` dylib | `12.0` / `27.1` | `CLibSolv` / `0fb4917946d7f03497de859dbbb401db303c9351` / `0x2(adhoc)` | 0 |
| `.../Frameworks/libarchive.framework/libarchive` | 33,536 | `e5e818ad27dc0a04c04540bb40faf8c8b2fa88e62653d73464998dcf399d1274` | 1-arch fat `[arm64]` dylib | `12.0` / `27.1` | `libarchive` / `142be7614ca5cda7440d05ab363f2fd1a1cf5da7` / `0x2(adhoc)` | 0 |
| `.../Frameworks/libswiftCompatibilitySpan.dylib` | 138,176 | `e4d900059fd8cefef6f0b67df906a915a3114f5bae5153b00bb59ad2026860b9` | fat (`arm64` + `arm64e`) dylib | `14.0` / `19.0` | `libswiftCompatibilitySpan.dylib` / `55fe1dc405206d2296911c3d36e633c94774513e` (`arm64e`), `9e5d564a11b95e19a7fa56c6625579d8f056f0a8` (`arm64`) / `0x2(adhoc)` | 0 |

### `LC_RPATH` and Dynamic Dependencies (`otool -L` / `otool -l`)

- **`Applications/irisin.app/irisin`:**
  - `LC_RPATH` entries (all 4 present in both `.deb`s):
    1. `/usr/lib/swift`
    2. `@executable_path/Frameworks`
    3. `/var/jb/usr/lib`
    4. `@loader_path/.jbroot/usr/lib`
  - Non-system linked libraries (`otool -L`): `@rpath/WCDBSwift.framework/WCDBSwift` and `@rpath/libswiftCompatibilitySpan.dylib` (plus Apple system frameworks/dylibs and weak `/usr/lib/swift/libswiftXPC.dylib`, etc.). Does **not** link `libarchive.framework`, `CLibSolv.framework`, `libroot`, `libvroot`, or `libjailbreak` at load time (`JailbreakRoot.swift` calls `dlopen()` at runtime on `Bundle.main.bundlePath + "/.jbroot/usr/lib/libroothide.dylib"` and `@rpath/libroot.dylib`, falling back to `"/var/jb"`).
- **`usr/libexec/irisind`:**
  - `LC_RPATH`: `/usr/lib/swift`
  - `otool -L`: Apple system frameworks/Swift dylibs only (`Foundation`, `CoreFoundation`, `libobjc`, `libSystem`, `libc++`, Swift runtime; zero embedded frameworks, zero `IOKit`/`libarchive`).
- **`usr/libexec/irisin-install`:**
  - `LC_RPATH`: `/usr/lib/swift`
  - `otool -L`: Apple system frameworks (`UIKit`, `IOKit`, `Security`, `CryptoKit`, `Metal`, `Vision`, `libsqlite3`, `libz`, `libbz2`, `libiconv`, `libxml2`, Swift runtime — `IcliKit` (`owngoal-dev/icli` `1.1.0`), `libarchive.xcframework`, and `libsolv.xcframework` are statically linked into `irisin-install`; includes `IcliKit` `__launchctl` Mach-O section).
- **`usr/bin/irisin-cli`:**
  - `LC_RPATH`: `/usr/lib/swift`, `@executable_path/../../Applications/irisin.app/Frameworks`
  - `otool -L`: Apple system libraries + `@rpath/WCDBSwift.framework/WCDBSwift` (resolved via the relative path to `irisin.app/Frameworks` that works identically in `/var/jb` and `.jbroot-*`).
- **`WCDBSwift.framework/WCDBSwift`:**
  - `LC_RPATH`: `/usr/lib/swift`, `@executable_path/../Frameworks`, `@loader_path/Frameworks`. Links Apple system libraries only.
- **`CLibSolv.framework` & `libarchive.framework`:**
  - `nm -g` reports `no symbols`; neither executable references them in `otool -L` (artifact of SPM static-vs-xcframework linkage).

### Code Signing & Bundle Seal Observation

- All 8 Mach-O files are ad-hoc signed by `ldid -Cadhoc` (`flags=0x2(adhoc)`, both SHA-1 and SHA-256 CodeDirectories, `Info.plist=not bound`, `Sealed Resources=none`).
- Because `Scripts/package-deb.sh` deletes `irisin.app/_CodeSignature`, running macOS `codesign -v --deep --strict` on the unpacked upstream `irisin.app` fails (`rc=1: code has no resources but signature indicates they must be present`).
- Local host verification confirmed that re-signing the 4 embedded framework/dylib Mach-Os with `codesign --force --sign -` followed by `codesign --force --sign - --entitlements <extracted_irisin_ent>` on `irisin.app` produces a bundle that passes `codesign -v --deep --strict` (`rc=0`, binding `Identifier=wiki.qaq.irisin`, `Info.plist entries=44`, `Sealed Resources version=2 rules=10 files=96`, `flags=0x2(adhoc)`). Note `codesign` uses `Hash choices=sha256` by default whereas upstream `ldid` outputs `sha1,sha256` (`Identifier=irisin`, `Sealed Resources=none`).

### Original Entitlements Analysis

Check of **critical security/sandbox entitlements** across all 4 executables (`tools/ldid_macosx_arm64 -e`):
- `get-task-allow`: **ABSENT** on all 4 binaries (and frameworks).
- `task_for_pid-allow` / `run-unsigned-code` / `com.apple.private.cs.debugger`: **ABSENT** on all 4 binaries.
- `com.apple.private.persona-mgmt`: **ABSENT** on all 4 binaries (Irisin does **not** use persona 99 or `posix_spawnattr_set_persona_*`).
- `platform-application`: **PRESENT** (`<true/>`) on all 4 executables (`irisin`, `irisind`, `irisin-install`, `irisin-cli`).

Exact entitlements per binary:

1. **`irisin` (25 keys):**
   - Identity & sandbox: `application-identifier = "wiki.qaq.irisin"`, `platform-application = true`, `wiki.qaq.irisin.client = true`, `com.apple.private.security.no-sandbox = true`, `com.apple.private.security.no-container = true`, `com.apple.private.security.container-required = false`.
   - XPC to daemon: `com.apple.security.exception.mach-lookup.global-name = ["wiki.qaq.irisin.service"]`.
   - Filesystem & storage classes: `com.apple.security.exception.files.absolute-path.read-write = ["/"]`, `com.apple.security.exception.files.home-relative-path.read-write = ["/Library/CloudStorage/", "/Library/Mobile Documents/"]`, and 7 storage classes (`AppBundles`, `AppDataContainers`, `CloudDocsDB`, `CloudKit`, `MobileDocuments`, `ciconia`, `iCloudDrive`).
   - TCC/Keychain/Network/Cellular/Translation/DeviceName: `com.apple.private.tcc.allow = ["kTCCServiceFaceID"]`, `com.apple.private.system-keychain = true`, `keychain-access-groups = ["com.apple.mobilesafari", "wiki.qaq.irisin"]`, `com.apple.security.network.client = true`, `com.apple.CommCenter.fine-grained = ["spi", "phone", "identity", "data-usage", "data-allowed", "data-allowed-write"]`, `com.apple.developer.device-information.user-assigned-device-name = true`, `com.apple.private.translation = true`.
   - GPU/Metal/CoreImage/Vision IOKit user clients (both `com.apple.security.iokit-user-client-class` and `com.apple.security.exception.iokit-user-client-class`): 24 classes (`AGX*`, `IOAccel*`, `IOGPUDeviceUserClient`, `IOSurface*`, `IOMobileFramebufferUserClient`, `AppleJPEGDriverUserClient`, `H11ANEInDirectPathClient`, `AppleParavirt*`, `AppleVirtIONeuralEngineDeviceUserClient`, `IOHID*`).
2. **`irisind` (4 keys):**
   - `platform-application = true`, `com.apple.private.security.no-sandbox = true`, `com.apple.private.security.storage.AppBundles = true`, `com.apple.private.security.storage.AppDataContainers = true`.
3. **`irisin-cli` (8 keys):**
   - `application-identifier = "wiki.qaq.irisin"`, `platform-application = true`, `wiki.qaq.irisin.client = true`, `com.apple.private.security.no-sandbox = true`, `com.apple.private.security.no-container = true`, `com.apple.private.system-keychain = true`, `keychain-access-groups = ["com.apple.mobilesafari", "wiki.qaq.irisin"]`, `com.apple.security.network.client = true`.
4. **`irisin-install` (143 keys):**
   - Core/sandbox (4): `platform-application = true`, `com.apple.private.security.no-sandbox = true`, `com.apple.private.security.no-container = true`, `com.apple.private.security.container-required = false`.
   - LaunchServices / MobileInstallation / Containers / Launchd / FrontBoard (`IcliKit`, 19 keys):
     - `com.apple.private.mobileinstall.allowedSPI = ["Browse", "Lookup", "Install", "Uninstall", "InstallForLaunchServices", "UninstallForLaunchServices", "CopyInstalledAppsForLaunchServices"]`
     - `com.apple.private.coreservices.{canmaplsdatabase, can-perform-rebuild-registration, lsaw, can-register-install-results, can-send-install-notifications, canforcedatabasegc, canmapbundleidtouuid}` + `com.apple.lsapplicationworkspace.rebuildappdatabases`
     - `com.apple.private.installcoordinationd.daemon`, `com.apple.private.MobileContainerManager.{allowed, delete}`, `com.apple.private.security.container-manager`
     - `com.apple.private.xpc.launchd.per-user-lookup`, `com.apple.private.xpc.service-configure`
     - `com.apple.backboardd.launchapplications`, `com.apple.springboard.launchapplications`, `com.apple.frontboard.launchapplications`, `com.apple.frontboard.shutdown`
   - Data-vault storage classes (`com.apple.private.security.storage.*`): 120 boolean `<true/>` entries (inherited from `Filad` across iOS 18.6–27.0 and older Procursus tools so extracting arbitrary packages into protected paths such as Preferences/Keychains does not fail with `EPERM`).

---

## 5. Architecture & Security Model Comparison vs Sileo

| Aspect | Sileo (`org.coolstar.SileoStore` in Liter8) | Irisin (`wiki.qaq.irisin`) |
| --- | --- | --- |
| Privilege escalation | Setuid root helper `giveMeRoot` (`04755`) inside `Sileo.app`, spawned with persona 99 (`personaalloc` in `device/boot/jbboot.sh`) | **No root helper inside `.app`** and **no persona 99**. App (`mobile`) connects over XPC Mach service `wiki.qaq.irisin.service` to on-demand root LaunchDaemon `/usr/libexec/irisind`. |
| Caller authentication | Setuid helper checks parent/caller | `IrisinDaemon/PeerAuthenticator.swift` validates kernel `audit_token_t`: `pid > 1`, `euid` `0` or `501`, **strictly `true`** for `platform-application`, `com.apple.private.security.no-sandbox`, and `wiki.qaq.irisin.client`, and `proc_pidpath` must resolve to root-owned non-group/other-writable `/Applications/irisin.app/irisin` (under `installRoot`) OR an `ExecutableAdmission`-approved root-owned executable with `euid == 0` (e.g., `irisin-cli`). |
| Installer engine | Spawns `/usr/bin/dpkg`, `/usr/bin/apt-get`, `/usr/bin/uicache` | `irisind` spawns `irisin-install` (`setsid()`, empty env, JSON `InstallerJob` on stdin). Native Swift/libarchive/libsolv unpacking & `/Library/dpkg/{status,info,triggers}` DB management; `IcliKit` for in-process LaunchServices app registration, respring, and launchd bootstrap. Still spawns bootstrap shell for maintainer scripts (`DISABLE_TWEAKS=1`). |
| Rootless install path in Liter8 | Staged on System volume (`/Applications/Sileo.app`) in SSHRD (`device/sshrd_provision.sh`), not managed via dpkg | Upstream `.deb` installs to `/var/jb/Applications/irisin.app` (`Data` volume) + `/var/jb/usr/libexec/*` + `/var/jb/usr/bin/irisin-cli` + `/var/jb/Library/LaunchDaemons/wiki.qaq.irisind.plist`. Must remain `uid 0` root-owned and non-writable by group/other (`0755`), including `/var/jb` parent chain for `ExecutableAdmission` / `isTrustedExecutable`. |
| RootHide install path | `$JBROOT/Applications/Sileo.app` + `../../.jbroot` | `$JBROOT/Applications/irisin.app` + `../../.jbroot`, plus `usr/libexec/{irisind,irisin-install}`, `usr/bin/irisin-cli`, `Library/LaunchDaemons/wiki.qaq.irisind.plist`. RootHide must **exclude** `/var/jb` paths (see Section 6). |

---

## 6. Rootless vs RootHide, A12 `22H390` PPL vs A13 iOS 27 TXM, and Liter8 Integration Gaps

### 6.1 Kernel Code Signing, TXM, and PPL Implications

1. **Mach-O slice safety (`arm64` thin):**
   - All Irisin executables and frameworks (except universal `libswiftCompatibilitySpan.dylib`) are `arm64` thin. On `arm64e` hardware (A12 `22H390` and A13 iOS 27), third-party jailbreak apps/daemons/CLI tools run natively as `arm64` userland processes without PAC ABI mismatches and are never injected into `arm64e` Apple processes.
   - None of Irisin's binaries allocate or mutate dynamic executable memory (`JIT` / `run-unsigned-code` / `get-task-allow`), so PPL executable-page protection on A12 `22H390` is not violated.
2. **A13 iOS 27 TXM (`txm-boot-permissive` in `Sources/Liter8Core/Resolvers/TXM/TXMConstraintsResolver.swift` + `KernelAMFIResolver.swift` + `KernelCodeSigningResolver.swift`):**
   - In Liter8's permissive TXM / AMFI / CS mode, ad-hoc CDHashes and `platform-application` entitlements are tolerated. Because `get-task-allow` and `task_for_pid-allow` are already absent upstream, no debugger-strip is required for those keys.
3. **A12 `22H390` PPL (`KernelPPLTrustCacheResolver.swift`):**
   - Ad-hoc executables outside Apple's static trustcache rely on Liter8's PPL trust-cache / AMFI / restricted-entitlements patches, and `/private/var` mount options (`nosuid` check in `device/finalize.sh`, though note Irisin uses **no** `04755` setuid binaries anyway).
   - **Important hardware-unverified risk:** `device/fetch_payloads.sh` strips `Sileo.app` and `RootHide.app` down to Liter8's 8-entitlement profile (`sileo.ent` / `roothide-app.ent`). **You CANNOT strip Irisin to those 8 entitlements:** doing so removes `wiki.qaq.irisin.client` and `com.apple.security.exception.mach-lookup.global-name` (`wiki.qaq.irisin.service`), breaking `irisind` authentication, and removes `IcliKit` / storage entitlements on `irisin-install`. At the same time, keeping all 25 (`irisin`) + 143 (`irisin-install`) entitlements — especially `com.apple.private.xpc.service-configure`, `com.apple.private.security.storage.*`, `com.apple.CommCenter.fine-grained`, and `com.apple.private.tcc.allow` — has **not been tested** on Liter8's `n104ap` (iOS 27) or `22H390` (A12 PPL) kernels. If any entitlement causes AMFI rejection (`EPERM`/launch failure), `irisin` only strictly requires `platform-application`, `no-sandbox`, `no-container`, `container-required=false`, `wiki.qaq.irisin.client`, `mach-lookup.global-name`, `files.absolute-path.read-write`, `network.client`, `system-keychain` / `keychain-access-groups` (optional unless repo login), and IOKit GPU user-clients for Metal/UI rendering.

### 6.2 Concrete Liter8 Integration Gaps Found

1. **Gap 1 — Boot-Time LaunchDaemon Persistence (`wiki.qaq.irisind.plist`):**
   - `DEBIAN/postinst` calls `irisin-install` (`bootstrapIrisinDaemon`), which loads and starts `wiki.qaq.irisind` into the *currently running* `launchd` session only.
   - Across reboots / userspace reboots, **neither `device/boot/jbboot.sh` nor `device/boothelper/l8boot.c` currently loads `<jbroot>/Library/LaunchDaemons/*.plist` or `/var/jb/Library/LaunchDaemons/*.plist`**. (And `device/boot/jbboot.sh` notes early boot `launchd` returned `EPERM` (`0x1`) when directly spawning `/var/jb/bin/sh` before Data mounts.)
   - Without loading `wiki.qaq.irisind.plist` after `/private/var` mounts (e.g., inside `l8boot.c`'s `restart_opted_in_daemons()` or a post-mount boot step running `irisin-install <<< '{"bootstrapIrisinDaemon":{}}'` or `launchctl load` on `wiki.qaq.irisind.plist`), **every cold reboot leaves `wiki.qaq.irisin.service` unregistered**, causing `Irisin` to fail to connect to `irisind` (`browsing-only` / connection failure).
   - Furthermore, in RootHide mode, `device/roothide/l8roothide.c` (`cmd_rerandomize`) rewrites `liter8-roothide-fixlinks`, `liter8-tweaksign`, `etc/master.passwd`, and `kApps[]`, **but does NOT rewrite `<jbroot>/Library/LaunchDaemons/*.plist`**. Running `irisin-install` (`bootstrapIrisinDaemon`) or updating the plist during `rerandomize` is needed to refresh `ProgramArguments[0]` after `.jbroot-*` randomization (though `LaunchDaemon.preparePlist` adds `__Patched: true` specifically so RootHide `launchctl` handles rerandomization if `launchctl` loads it).

2. **Gap 2 — `irisin-install` Bypasses `/usr/bin/dpkg` and `/etc/dpkg/dpkg.cfg.d/` Hooks (CRITICAL for RootHide & Tweaks):**
   - Upstream `PackageTransaction` unpacks `.deb` files and updates `/Library/dpkg/status` + `info/` natively in Swift; it **never** invokes `/usr/bin/dpkg` and **never** parses `/etc/dpkg/dpkg.cfg.d/` (`rg` across `Packages/`, `IrisinShared/`, `Irisin/` confirms zero `dpkg.cfg` or `post-invoke` support).
   - Consequence in Liter8: **`liter8-roothide-fixlinks` (`device/tweaksign/roothide-fixlinks.sh`) and `liter8-tweaksign` (`device/tweaksign/tweaksign.sh`) will NOT run after packages are installed via Irisin GUI or `irisin-cli`.**
   - While `PackageFilesystem.swift` converts absolute symlinks inside packages via `BootstrapLayout.linkText()`, it does **not** create `.jbroot` symlinks beside unpacked bundles/binaries (`roothide-fixlinks`), and does **not** ad-hoc sign `flags=0x0` tweak/library Mach-Os under `TweakInject` / `PreferenceBundles` (`tweaksign`). Packages/tweaks installed through Irisin in RootHide or TXM/PPL mode that lack pre-created `.jbroot` symlinks or ad-hoc CDHashes can fail to resolve `@loader_path/.jbroot` or be rejected by AMFI/TXM/PPL until `liter8-roothide-fixlinks` / `liter8-tweaksign` is run manually or triggered after transactions.

3. **Gap 3 — `lhook` Injection & `DISABLE_TWEAKS=1` (`device/launchdhook/lhook.c` + `lhook_blacklist.h` + `lhook.deny`):**
   - `wiki.qaq.irisind.plist` sets `DISABLE_TWEAKS=1` in `EnvironmentVariables`, and `BootstrapLayout.rootEnvironment` sets `DISABLE_TWEAKS=1` when `irisin-install` spawns maintainer scripts — **however, Liter8's `device/launchdhook/lhook.c` does NOT check `DISABLE_TWEAKS`**, and only excludes setuid binaries (`kSetuidDeny`) and entries in `kHardDeny` / `kDefaultDeny` / `/var/jb/etc/lhook.deny` (`device/launchdhook/lhook.deny`).
   - Because `irisind` and `irisin-install` are **`0755` non-setuid**, `lhook` will inject `TweakLoader.dylib` (and `roothideinit.dylib` in RootHide mode) into `irisind`, `irisin-install`, and root maintainer scripts unless `irisind`, `irisin-install` (and optionally `irisin-cli`) are added to `lhook.deny` / `kDefaultDeny`.
   - Separately, in `lhook_blacklist.h`, `lhook_is_builtin_exempt_bundle_id()` explicitly exempts `org.coolstar.SileoStore`, `com.roothide.manager`, `com.roothide.patcher`, `xyz.willy.Zebra`, `com.opa334.TrollStore`, and `com.opa334.TrollStoreLite` — **`wiki.qaq.irisin` is missing**, so if bundle-id gating applies, `irisin.app` would not have the built-in exemption (`com.apple.private.security.no-container` also triggers `redirect_roothide_paths()` in `lhook.c` to set `CFFIXED_USER_HOME` inside `.jbroot` for `<jbroot>/Applications/irisin.app/irisin`, matching `postinst`'s `/var/mobile/Documents/wiki.qaq.irisin`).

4. **Gap 4 — RootHide Hooks, Fixlinks, and Rerandomize Lists (`l8roothidehooks`, `roothide_fixlinks`, `l8roothide`):**
   - `device/roothidehooks/l8roothidehooks.m`: `l8_rh_is_sensitive_app_id()` and `l8_rh_is_known_jb_scheme()` list `sileo`, `cydia`, `zbra`, `filza`, `roothide`, etc., and **omit `wiki.qaq.irisin` and scheme `irisin`**. (On RootHide, `irisin.app` residing inside `.jbroot-*` is still matched dynamically by `l8_rh_is_jailbreak_bundle_path`, whereas rootless mode or scheme queries to `irisin://` would not match static lists.)
   - `device/roothide_fixlinks.py` (`KNOWN_RUNTIME_DIRS`) and `device/tweaksign/roothide-fixlinks.sh:283` hardcode `Applications/Sileo.app`, `Applications/RootHide.app`, `Applications/Patcher.app` — **`Applications/irisin.app` (lowercase) is absent**, so standalone fixlinks sweeps would not automatically recognize it as a known `.app` runtime dir unless added.
   - `device/roothide/l8roothide.c`: `kVarCleanRules` (`wiki.qaq.iGhostVT` is present, `wiki.qaq.irisin` is absent) and `cmd_rerandomize` `kApps[]` (`Sileo.app`, `RootHide.app`, `Patcher.app` for `uicache -p`) do **not** include `Applications/irisin.app`. After a `.jbroot` rerandomization, `irisin.app` would need explicit re-registration (`uicache -p` or `irisin-install` `rebuildIconCache`).

5. **Gap 5 — `bootstrap_1900.tar.zst` `Package: essential` Dependency Constraint:**
   - Verified directly inside `device/bootstrap_1900.tar.zst` (`dpkg/status`):
     `Package: essential` (`Version: 0-5`) carries `Depends: org.coolstar.sileo (>= 2.1) | xyz.willy.zebra (>= 1.1.19) | me.apptapp.installer (>= 5.1) | cydia | openssh-server`.
   - Because `wiki.qaq.irisin` (`5.1.11`) has **no `Provides: org.coolstar.sileo`**, Irisin **cannot replace Sileo alone** unless `openssh-server` (or Sileo itself / a dummy satisfied dependency) is installed in `dpkg/status`; otherwise `PackageTransaction.validateFinalState()` (`PackageTransaction+Validation.swift`) or `apt --fix-broken install` will fail on broken `essential`.

6. **Gap 6 — `LC_RPATH /var/jb/usr/lib` in RootHide `irisin` Binary:**
   - Upstream ships identical Mach-Os in both `.deb`s, so `Applications/irisin.app/irisin` in `iphoneos-arm64e.deb` carries both `/var/jb/usr/lib` and `@loader_path/.jbroot/usr/lib` in `LC_RPATH`.
   - While `irisin` currently resolves no load-time `@rpath` libraries from `/var/jb/usr/lib` (only `WCDBSwift` and `libswiftCompatibilitySpan.dylib` in `@executable_path/Frameworks`), Liter8's RootHide policy (`rh_check_sileo_rpath` in `device/finalize.sh` and `device/fetch_payloads.sh`) explicitly rejects `/var/jb` references inside RootHide Mach-Os.

7. **Gap 7 — Rootless Ownership & System-vs-Data Split:**
   - In Liter8 rootless mode, `Sileo.app` is staged on the immutable System volume (`/Applications/Sileo.app`) during SSHRD provisioning (`device/sshrd_provision.sh`), avoiding Data-volume signing issues, whereas Irisin's package installs into `/var/jb/Applications/irisin.app` (`Data` volume) and expects `/var/jb/Library/dpkg/status` updates. If installed via `dpkg -i` in `device/finalize.sh`, ensure `/var/jb`, `/var/jb/Applications/irisin.app`, `/var/jb/usr/libexec`, `/var/jb/usr/bin`, and all 4 binaries remain `0:0` (`root:wheel`/`root:root`) and `0755` (`ExecutableAdmission` rejects group/world write or non-root directory owners anywhere below `installRoot`, and `S_IWGRP|S_IWOTH` on any component blocks `irisind` from admitting `irisin-cli`).

---

## 7. Concrete Liter8 Integration Recommendations

### 7.1 Pin Files (`device/irisin.pin` and `device/irisin-roothide.pin`)

Follow the exact convention established by `device/ellekit.pin` and `device/ellekit-roothide.pin`:

1. **`device/irisin.pin`** (rootless `iphoneos-arm64`):
   - `IRISIN_VERSION="5.1.11"`
   - `IRISIN_DEB_NAME="wiki.qaq.irisin_5.1.11_iphoneos-arm64.deb"`
   - `IRISIN_DEB_URL="https://github.com/Lakr233/Irisin/releases/download/v5.1.11/wiki.qaq.irisin_5.1.11_iphoneos-arm64.deb"`
   - `IRISIN_DEB_SHA256="46d8bc6d341799fbb62946481801cf091483d35e7ac4451c40f8d960e64308db"`
   - `IRISIN_APP_PREFIX="var/jb/Applications/irisin.app"` (matching the `.deb` payload tree)
   - Inner binary SHA-256 constants (`irisin`, `irisind`, `irisin-install`, `irisin-cli`, `WCDBSwift`, `CLibSolv`, `libarchive`, `libswiftCompatibilitySpan.dylib`) for tamper/drift verification after extraction.

2. **`device/irisin-roothide.pin`** (RootHide `iphoneos-arm64e`):
   - `IRISIN_ROOTHIDE_VERSION="5.1.11"`
   - `IRISIN_ROOTHIDE_DEB_NAME="wiki.qaq.irisin_5.1.11_iphoneos-arm64e.deb"`
   - `IRISIN_ROOTHIDE_DEB_URL="https://github.com/Lakr233/Irisin/releases/download/v5.1.11/wiki.qaq.irisin_5.1.11_iphoneos-arm64e.deb"`
   - `IRISIN_ROOTHIDE_DEB_SHA256="fc2ab90a57c713dae973bad016fd172b03c3637b37f3f70c309aefad24451740"`
   - `IRISIN_ROOTHIDE_APP_PREFIX="Applications/irisin.app"`

*(Alternatively, because `Irisin` ships no pre-injected runtime libs beyond its own `.deb` and needs `dpkg -i` registration/daemon setup, keep both pins separate — matching `ellekit.pin` / `ellekit-roothide.pin` — and stage sanitized copies/debs just like `fetch_payloads.sh` handles `ellekit` / `roothide`.)*

### 7.2 `device/fetch_payloads.sh` Download, Verification, and Sanitization

1. **Download & Outer Verification:**
   - Download the `.deb` to `device/` (or stage directory) and enforce `shasum -a 256` equality against the `.pin` digest before unpacking (`ar`/`tar -xf data.tar.xz`).
   - Do **not** blindly overwrite entitlements using `sileo.ent` / `roothide-app.ent`! Preserve each Mach-O's own extracted entitlements (`$TOOLS/ldid_macosx_arm64 -e`, noting `/opt/homebrew/bin/ldid` on the build host lacks `libplist-2.0.4.dylib`).
   - Assert via Python plist check or `ldid -e` that `get-task-allow`, `task_for_pid-allow`, and `run-unsigned-code` are absent, and assert required keys remain present (`wiki.qaq.irisin.client` on `irisin`/`irisin-cli`, `com.apple.private.xpc.service-configure` on `irisin-install`, `MachServices` / `platform-application` / `no-sandbox`).
2. **RootHide-Specific Mach-O & Link Sanitization (staged RootHide `.deb` or extracted tree):**
   - Run `install_name_tool -delete_rpath /var/jb/usr/lib Applications/irisin.app/irisin` **before** re-signing so `rh_check_sileo_rpath`-style `/var/jb` audits pass cleanly (`@loader_path/.jbroot/usr/lib` stays intact).
   - Run `python3 device/roothide_fixlinks.py` on the unpacked RootHide tree (or add `Applications/irisin.app` to `KNOWN_RUNTIME_DIRS`) so `irisin.app`, `usr/libexec/{irisind,irisin-install}`, and `usr/bin/irisin-cli` ship/stage with proper `.jbroot` relative symlinks if pre-staged rather than installed via `roothide-fixlinks`.
   - Re-sign all embedded Mach-Os in `irisin.app/Frameworks/` (`WCDBSwift`, `CLibSolv`, `libarchive`, `libswiftCompatibilitySpan.dylib`) with `$TOOLS/ldid_macosx_arm64 -S -Cadhoc` (or `codesign --force --sign -`), then re-sign `irisin.app` with `codesign --force --sign - --entitlements <irisin.ent>` if `_CodeSignature/CodeResources` bundle verification via `codesign -v --deep --strict` is desired (as done for `Sileo.app`), **and** re-sign `irisind`, `irisin-install`, `irisin-cli` with `$TOOLS/ldid_macosx_arm64 -S<ent> -Cadhoc` + verify `Signature=adhoc` (`codesign -dvvv`)! Note: if `fetch_payloads.sh` modifies `irisin` (e.g. `delete_rpath`) or reseals `irisin.app` with `_CodeSignature`, repackage or extract cleanly so `dpkg` md5sums/hashes match, OR install the sanitized payload cleanly rather than mutating binaries post-install without updating dpkg records.
3. **Optional `default-list-managed.plist` Populate Step (Recommended for Liter8 Rootless):**
   - Since Liter8 ships `bootstrap_1900.tar.zst` (`1900` suite) even on iOS 27, whereas `default-list-iphoneos-arm64.plist` selects `apt.procurs.us 3000 main` for `iOS >= 18`, consider writing an explicit XML plist into `irisin.app/default-list-managed.plist` (or documenting the mismatch if left untouched) if curated initial repos are desired for Liter8 rootless installs. *(Check whether modifying `irisin.app/default-list-managed.plist` invalidates `CodeResources` if sealed with `codesign` — modify it **before** running `codesign --force --sign -`.)*

### 7.3 `device/finalize.sh`, Boot, and Hook Integration Checklist

Because `Irisin` installs a LaunchDaemon (`wiki.qaq.irisind`) + CLI + helper rather than only a GUI `.app`, full end-to-end integration requires coordinated updates beyond `finalize.sh`:

1. **`device/finalize.sh` Installation & `--check`:**
   - **Coexistence / `essential` guard:** Keep `org.coolstar.sileo` / `openssh-server` installed (do not remove Sileo unless `openssh-server` or another `essential` provider remains present).
   - **Install via `dpkg -i` (staging `.deb` on device):** Using `dpkg -i` runs `DEBIAN/postinst` cleanly (creating `/var/mobile/Documents/wiki.qaq.irisin` with `501:501`, executing `irisin-install <<< '{"bootstrapIrisinDaemon":{}}'`, and registering `irisin.app` via `rebuildIconCache`), and in RootHide mode triggers `/etc/dpkg/dpkg.cfg.d/liter8-roothide-fixlinks` on Irisin's own files during that `dpkg -i` pass. Follow `finalize.sh`'s pattern: hold if pinned (`apt-mark hold wiki.qaq.irisin` or leave upgradable intentionally), verify `Applications/irisin.app/irisin`, `usr/libexec/irisind`, `usr/libexec/irisin-install`, `usr/bin/irisin-cli` exist with `0:0` (`root:wheel` / `root:root`) and `0755`, verify **zero** `/var/jb` strings in RootHide `LC_RPATH` / `wiki.qaq.irisind.plist`, verify `.jbroot` links in RootHide, verify `uicache -p` / `uicache -l | grep wiki.qaq.irisin` registration, and check `launchctl print system/wiki.qaq.irisind` / Mach lookup availability.
   - **`--check`:** Assert `dpkg -s wiki.qaq.irisin` (`install ok installed`), `stat` (`0:0`, `0755` on all 4 binaries and parent dirs `/var/jb`/`usr`/`libexec`/`bin`/`Applications`/`irisin.app`), `IrisinCurrentArchitecture` matches mode (`iphoneos-arm64` vs `iphoneos-arm64e`), `wiki.qaq.irisind.plist` points to the exact resolved `irisind` path (no `/var/jb` leak on RootHide, `ProgramArguments[0]` exists `-x`), `wiki.qaq.irisind` is registered in `launchd`, and `wiki.qaq.irisin` appears in LaunchServices (`uicache -l` or `irisin-install`).
2. **Supporting Infrastructure Needed Outside `finalize.sh` (for full reboot + tweak support):**
   - **Boot helper (`device/boothelper/l8boot.c`):** Add a post-mount opt-in daemon bootstrap step so `wiki.qaq.irisind.plist` is loaded into `launchd` on every boot once `/private/var` is mounted (and re-run `irisin-install` `bootstrapIrisinDaemon` or `launchctl load` after `.jbroot` changes).
   - **Spawn hook (`device/launchdhook/lhook.deny` & `lhook_blacklist.h`):** Add `irisind`, `irisin-install`, and `irisin-cli` to `device/launchdhook/lhook.deny` (until `lhook.c` respects `DISABLE_TWEAKS=1`), and add `wiki.qaq.irisin` to `lhook_is_builtin_exempt_bundle_id()`.
   - **RootHide helpers (`device/roothidehooks/l8roothidehooks.m`, `device/roothide_fixlinks.py`, `device/tweaksign/roothide-fixlinks.sh`, `device/roothide/l8roothide.c`):** Add `wiki.qaq.irisin` / `"irisin"` scheme to hiding rules, add `Applications/irisin.app` to `KNOWN_RUNTIME_DIRS` / `kApps[]` / varclean rules, and document or bridge the fact that packages installed via `irisin-install` do not automatically trigger `liter8-roothide-fixlinks` or `liter8-tweaksign`.

---

## 8. Smallest Discriminating Hardware Tests (Before Enabling by Default)

1. **AMFI / TXM / PPL Entitlement Acceptance Test (rootless `n104ap` & RootHide `22H390`):** Install `wiki.qaq.irisin_5.1.11` with original entitlements; spawn `/usr/bin/irisin-cli --help` and `echo '{}' | <prefix>/usr/libexec/irisin-install` over SSH and check `os_log` / `dmesg` for any AMFI `code signature` or restricted-entitlement rejection.
2. **End-to-End Daemon + App Test:** Launch `Irisin` on SpringBoard, verify `irisind` auto-launches on XPC lookup (`ps aux | grep irisind`) and `PeerAuthenticator` admits `irisin` (no `peer rejected` in `irisind` logs), install a tiny pure-data `.deb` and a `.app` `.deb` via Irisin GUI, confirm `IcliKit` `rebuildIconCache` registers the new `.app` without a separate `uicache` call.
3. **Cold/Userspace Reboot Persistence Test:** Trigger userspace reboot (`l8boot` / `jbboot.sh`), re-open `Irisin`, and verify `wiki.qaq.irisind` is reachable (confirming whether boot-time loading in `l8boot.c` is active).
4. **RootHide Tweak-Install Regression Test:** Install a `.deb` containing a tweak `.dylib` (un-signed `flags=0x0` or `@loader_path/.jbroot` relative dependency) through Irisin rather than `apt`, and test whether SpringBoard loads it vs failing until `roothide-fixlinks` + `tweaksign` run.
