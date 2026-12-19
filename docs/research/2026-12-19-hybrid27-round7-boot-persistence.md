# Boot Persistence & Semi-Untethered Feasibility — iPhone XS Max Hybrid iOS 27.2.1 (`iPhone11,6` / `d331pap`, `22H390` + `24B156`)

- **Date:** 2026-12-19
- **Repo commit audited:** `96fc7e0` (`HEAD -> main`)
- **Live device inspected (read-only SSH):** `iPhone11,6` (`d331pap`, A12 `T8020`, `ChipID 0x8020`, `BoardID 0x1A`), running kernel `xnu-11417.140.69.706.66~1/PATCHED_ARM64_T8020` (`Darwin 24.6.0`), userland `iPhone OS 27.2.1 (24B156)`, RootHide mode (`.jbroot-<HEX>`, `/var/jb` absent).
- **Sensitivity note:** Personal hostname, 96-hex Preboot boot-manifest directory hash, credentials, ECIDs, nonces, serial numbers, and tickets are redacted or omitted. No production code, device state, or reboot action was executed.

## Executive Summary

1. **Cold boots unconditionally require pwn DFU (`usbliter8` + RP2350) today** because A12 (`T8020`) production-fused SecureROM -> LLB -> `iBoot-11881.140.96` enforce Image4 (`IMG4` / `IM4M` / `DGST` / `BNCH`) signature verification anchored in immutable mask ROM, and `iOS 18.7.12` (`22H390`) has **no public kernel/PPL exploit** (Dopamine stops at `18.7.1`).
2. **Stock `22H390` cold boot cannot boot the live hybrid `24B156` rootfs** — and on the live device right now, `nvram auto-boot` is **`false`**, so a cold reboot stops in iBoot Recovery rather than even attempting OS boot. Even with `auto-boot=true`, `/` is mounted directly on `/dev/disk1s1` (modified in place, no `@com.apple.os.update-*` snapshot suffix, `snaputil -l /` fails with `Invalid argument`), Preboot Cryptexes hold the modified `24B156` `dyld_shared_cache_arm64e` (subcache `.19` rewritten in place), `/sbin/launchd` is `24B156` (`--reclaim-metadata` / weak-loaded `/usr/lib/lhook`), and `24B156` relies on `boot-hybrid-sep`'s 2,051 kernel compatibility patches (SSV panic bypasses, shared region `0x200000000`, `mach_msg2`, sandbox, AKS, IOMFB, IOSurface, etc.).
3. **Semi-tethered userspace reboot (`l8reboot`, `pfwatch`, `l8boot`, `l8rebootui.dylib`) is fully installed, hash-verified, RootHide-compatible, and properly signed on the live device — but `reboot3(RB2_USERREBOOT)` has ZERO recorded executions on this device** (`pfwatch.log` has 0 `reboot`/`l8reboot` lines; `launchd.log` has 0 `userspace reboot` lines). `/usr/local/bin/l8reboot status` executes cleanly under A12 PPL + `StaticTrustCache` and returns `JAILBROKEN / euid=0 lhook_session=on` (`rc=0`).
4. **Concrete bugs and gaps found in the semi-tethered reboot stack:**
   - **High (`device/sshrd_hybrid_transplant.sh:822`):** Deploys `/mnt1/usr/local/bin/l8reboot` without creating or updating `/mnt2/root/.liter8/l8reboot.sha256` (live phone only has a matching pin from an earlier `sshrd_provision.sh` run).
   - **High (`device/rebootui/l8rebootui.m:536-573, 606-607`, `UNVERIFIED` on iOS 27.2.1):** `GeneralSettingsUI.framework` relocated to `/System/Library/PrivateFrameworks/Settings/GeneralSettingsUI.framework` on `24B156` (`l8_is_watched_image`'s substring still matches), **but** its `Info.plist` now declares `SettingsExperienceAttributes: GeneralSettingsUI.GeneralSettings` and `Preferences` references Swift `_TtC11SettingsApp31GeneralSettingsListItemProvider`. Whether `PSGGeneralController` still renders **Settings > General** and whether `Preferences` Seatbelt allows `access("/private/var/mobile", W_OK | X_OK)` and atomic writes remain unverified.
   - **Medium (`device/reboot/l8reboot.c:145-167`):** Unlinks `<jbroot>/.lhook_enabled` **before** calling `reboot3(RB2_USERREBOOT)` and does not restore it if `reboot3()` fails.
   - **Medium (Live crash observation):** `Preferences-2026-12-19-195402.ips` shows `CODESIGNING / Invalid Page` (`SIGKILL`) at `0x0000000c0ebf8000` (above `-[NSConcreteMapTable setObject:forKey:]`) with `lhook`, `libinjector.dylib`, `l8cdp.dylib`, `l8localauth.dylib`, and `l8rebootui.dylib` loaded (consistent with `22H390` lacking `kernel-codesign-invalid` relaxation; `l8rebootui.m` itself uses only ObjC `method_setImplementation`, not executable-page patching).
   - **Low (`device/boothelper/l8boot.c:693-713` + live `jbboot.log`):** RootHide `launchctl` double-prefixes `<jbroot>` in the `com.apple.atrun.plist` error path (`Bootstrap failed: 119`).
   - **Low (`scripts/device_userspace_reboot.py:480-507, 647-659, 311`):** Auto-`iproxy` only triggers for `localhost:2222` (not `127.0.0.1`), post-reboot check uses `"pfwatch" not in ps_text` substring match, and `_read_jbboot_starts` reads the entire unrotated `/var/mobile/jbboot.log` (161 starts / 34 KB today).

---

## 1. Hardware Secure Boot Chain on A12 (`T8020`, `22H390`)

### 1.1 Chain of trust and absence of SPTM/TXM on A12

On A12 (`T8020`, `ChipID 0x8020`, `BoardID 0x1A`), iOS `18.7.12` (`22H390`) ships **no SPTM, no TXM, and no PMP**, using in-kernel **PPL (`PMAP_CS`)** and **`StaticTrustCache`** instead (`Sources/Liter8Core/Firmware/IPSWManifest.swift:924-946`, `scripts/boot_artifacts.py:79-89`):

```text
SecureROM (immutable mask ROM)
  -> LLB / iBoot1 (NOR flash)
    -> iBoot2 / iBoot-11881.140.96.700.4 (Preboot)
      -> DeviceTree + StaticTrustCache (`trst`) + SEP (`rsep`) + KernelCache (`krnl`, xnu-11417 + PPL)
```

Primary-source codebase evidence:
- `Sources/Liter8Core/Firmware/IPSWManifest.swift:924-946`: `iphone11,6-d331pap-22H390` sets `preservesIM4PCompression: true`, `normalBootUsesStaticTrustCache: true`, `supportsTFP0KernelTaskPort: true`, and `optionalPassthroughFirmware: ["Ap,SecurePageTableMonitor", "PMP"]` (`WCHFirmwareUpdater` stays mandatory).
- `scripts/boot_artifacts.py:35-89, 172-185, 334-483`: `has_txm()` enforces SPTM/TXM pairing and returns `False` on `22H390`; `create_img4()` calls `liter8 img4 create` to wrap an `IM4P` with a device-provided `IM4M` ticket.
- `Sources/Liter8Core/Firmware/IMG4Signing.swift:4-39, 59-115`: explicitly embeds an existing Apple-signed `IM4M` ("it does not forge, alter, or re-sign Apple's manifest") and verifies the `BNCH` (`ApNonce`) property in constant time before `bootx`.
- `scripts/device_boot.py:558-646`: stage 1 sends raw patched `iBSS.raw` via `usbliter8ctl boot` (requiring `PWND:[usbliter8]` from the RP2350 PIO USB exploit); stages 2–6 upload `iBEC.img4`, firmware payloads, `DeviceTree.img4`, `SEP.img4`, and `Kernelcache.img4`, re-minting the TSS ticket if `iBEC` rotates `NONC:` (`lines 588-602`), calling `setenv boot-args` only in `--fresh-ticket` / `boot-rd` mode (`lines 626-644`), and issuing `bootx`.
- `docs/research/UNTETHERED_NVRAM_AND_ONDISK.md:188-199`: each stage verifies (1) certificate chain rooted in Apple's embedded Root CA inside SecureROM/iBoot, (2) `MANP` bindings (`BNCH` = `0x8A3`-entangled `ApNonce` on A12+ per `UNTETHERED_NVRAM_AND_ONDISK.md:107-131`, `BORD`, `CHIP`, `ECID`, `CPRO=1`, `CSEC=1`, `SDOM`, `CEPO`), and (3) `MANB -> OBJP -> DGST` SHA-384 match against the `IM4P` payload.

### 1.2 Why writing a patched kernelcache to disk cannot bypass Secure Boot

Any modification to `iBSS`, `iBEC`, `DeviceTree`, or `kernelcache` alters its `IM4P` SHA-384 digest, breaking `DGST` inside any Apple-signed `IM4M`. Apple TSS (`gs.apple.com`) only signs official Apple-built digests bound to `ECID`/`BNCH`/`CPRO=1`.

Live device evidence confirms stock Secure Boot artifacts remain intact on disk under Preboot (and are bypassed **only in RAM** via `usbliter8` pwn DFU):
- `/System/Library/Caches/com.apple.kernelcaches/` is **empty** (0 files).
- `/private/preboot/active` is a 96-byte pointer (`<96-hex-active-hash>`).
- `/private/preboot/<96-hex-active-hash>/System/Library/Caches/com.apple.kernelcaches/kernelcache`: `18,966,796` bytes (`Dec 16 20:19`), verified as `IMG4` (`has_IMG4=True`, `has_IM4P=True`, `has_IM4M=True`, `IM4P fourcc: b'krnl'`).
- `/private/preboot/<96-hex-active-hash>/usr/standalone/firmware/`: `devicetree.img4` (`44,596` B), `root_hash.img4` (`8,501` B, `IMG4`/`IM4P`/`IM4M`, `fourcc: b'isys'`), `sep-firmware.img4` (`6,316,373` B).
- Non-sensitive `nvram -p` key names observed (values omitted for sensitive keys): `StartupMute`, `SystemAudioVolumeSaved`, `auto-boot`, `backlight-level`, `backlight-nits`, `boot-args`, `boot-breadcrumbs`, `bootdelay`, `com.apple.System.tz0-size`, `fm-account-masked`, `fm-activation-locked`, `fm-locktype`, `fm-spstatus`, `obliteration`, `recovery-breadcrumbs`, `usbcfwflasherResult`, `user_language_enum`.
- Safe NVRAM values observed:
  - `auto-boot` = **`false`**
  - `boot-args` = `-v debug=0x2014e launchd_unsecure_cache=1 wdt=-1`
  - `oblit-begins`, `debug-enabled` = `<absent>`
- Safe `sysctl` values observed:
  - `kern.osversion`: `24B156` (hybrid userland)
  - `kern.osrelease`: `24.6.0` (from `22H390` XNU `11417.140.69.706.66~1/PATCHED_ARM64_T8020`)
  - `kern.secure_kernel`: `1`
  - `security.mac.amfi.developer_mode_status`: `1`

Even though `boot-args` contains `launchd_unsecure_cache=1` in NVRAM, stock production-fused `iBoot-11881.140.96` filters unauthorized `boot-args` tokens (`UNTETHERED_NVRAM_AND_ONDISK.md:61-87`), and XNU gates `cs_enforcement_disable` on `PE_i_can_has_debugger()` (`debug-enabled == 1`), which production-fused silicon does not grant without patched iBSS/kernel.

### 1.3 Why `usbliter8` cannot self-trigger from iOS

As documented in `docs/research/UNTETHERED_BOOTCHAIN.md:144-179`:
- Userspace/kernel (`lockdownd`, `nvram auto-boot=false`, `kern_shutdown.c`) can enter **iBoot Recovery**, not **BootROM DFU**.
- No primary source supports programmatic A12 BootROM DFU entry (`AAPL,dfu`, `iofid`, MobileGestalt).
- Even if DFU were entered, `usbliter8` requires an external RP2350 PIO USB **host** sending non-standard 4-byte `USB_PID_SETUP` `DATA0` packets (`exploit.c:251-315`) against SecureROM acting as a USB **peripheral** (`0x05AC:0x1227`). A device running SecureROM cannot host-exploit itself.

---

## 2. Semi-Untethered Feasibility on `22H390` + Hybrid `24B156`

### 2.1 Can stock signed `22H390` kernel cold-boot the hybrid `24B156` rootfs?

**No — for five independent, directly measured reasons:**

1. **`auto-boot` is currently `false` in NVRAM** on the live device: a cold reboot stops in iBoot Recovery mode before loading XNU.
2. **APFS root volume & snapshot state (SSV broken):**
   - Live `/sbin/mount`: `/dev/disk1s1 on / (apfs, sealed, local, read-only, journaled, noatime)` — mounted directly from `/dev/disk1s1`, with no `com.apple.os.update-<hash>@` snapshot suffix.
   - Live `snaputil -l /`: `fs_snapshot_list: Invalid argument`.
   - `24B156` was transplanted in place onto `/mnt1` (`device/sshrd_hybrid_transplant.sh`, `docs/runs/IPHONE11_6_IOS27_HYBRID_RUNBOOK.md:328-334`). Stock `22H390` kernel retains all four SSV/data-protection panic gates that `KernelPanicResolver` NOPs out (`Sources/Liter8Core/Resolvers/Kernel/KernelPanicResolver.swift:19-24`: `"Failed to find the root snapshot"`, `"root volume seal is broken"`, `"rootvp not authenticated after mounting"`, `"unencrypted data volume is not allowed"`).
3. **Preboot Cryptexes & modified DSC (`.19`):**
   - Live `/System/Cryptexes/{App,OS,Supplemental}` symlink to `../../private/preboot/Cryptexes/{App,OS,Supplemental}`.
   - Live `/private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld/` holds **84 entries / ~14.4 GB** of `24B156` DSC subcaches, including **`dyld_shared_cache_arm64e.19`** (`131,432,448` B, `rw-r--r--`, `Dec 19 13:24`) and `.01/.07/.13/.17/.34/.57` modified `Dec 18` — none matching `22H390`'s signed `root_hash.img4` or `22H390` userland.
4. **Modified `/sbin/launchd` and `/System/Library/xpc/launchd.plist`:**
   - `/System/Library/xpc/launchd.plist` (`1,339,181` B, `Dec 18 16:32`) differs from `.orig` (`2,534,100` B) and does not match the stock detached `launchd.plist.sig` (`20,109` B, `Nov 6 15:52`). Without `launchd_unsecure_cache=1` (filtered by stock iBoot), `/usr/libexec/launchd_cache_loader` rejects it (`launchd_cache_loader.log` confirms `Using unsecure cache: /System/Library/xpc/launchd.plist` on tethered boot).
   - `/sbin/launchd` is `24B156` (`0776cff2...`) weak-loading `/usr/lib/lhook` (ad-hoc signed). Stock `22H390` lacks `KernelAMFIResolver` and `KernelPPLTrustCacheResolver` (`Sources/Liter8Core/Resolvers/Kernel/KernelPPLTrustCacheResolver.swift:102-220`).
5. **Hybrid ABI incompatibility without `boot-hybrid-sep`:**
   - Even if SSV and code signing were bypassed, stock `22H390` XNU lacks the **2,051** `boot-hybrid-sep` compatibility patches (shared-region `0x200000000`, `mach_msg2`, sandbox eval/masks, `posix_spawn`, `priv_grant`, `sysctl`, `mach_port_guard`, `HIDEvent`, `IOGPU`, `IOMFB`, `IOSurface`, `CoreCapture`, `Skywalk`, `AKS`, `BatteryPack`, `WorkloopFlag`, `DevMotion`, `VMFlags`, `Haptics`). `24B156` userland cannot boot on unpatched `22H390` XNU.

*(Note: exact first-panic string on a deliberate stock cold boot with `auto-boot=true` is **UNVERIFIED** because no stock-boot run was performed and the device must not be rebooted.)*

### 2.2 What true semi-untethered would require — and public `22H390` primitive status

True semi-untethered jailbreaking on `iPhone11,6` (`22H390`) would require **all** of:
1. A **clean, stock-bootable SSV rootfs** (i.e., **not** the in-place `24B156` hybrid transplant on `/dev/disk1s1`; `24B156` would need to live on a **secondary APFS volume** like `palera1n` fakefs, leaving stock `22H390` SSV + `launchd.plist` + `Preboot` untouched so cold boot reaches stock `22H390` iOS).
2. A **signed sideloaded launcher app** (e.g., TrollStore/AltStore-class) running on stock `22H390`.
3. A **runtime kernel R/W exploit + A12 PPL bypass** (plus PAC bypass if rewriting kernel code/vtables) targeting `xnu-11417.140.69.706.66~1` (`22H390`).
4. Runtime application of **all 2,051 `boot-hybrid-sep` data/code patches** (or kernel-data equivalents where CTRR/KTRR write-protects `__TEXT_EXEC`!), trustcache insertion into PPL, and a **root-volume pivot + userspace reboot** into the secondary `24B156` volume.
   - **Critical hardware constraint:** On A12 (`T8020`), **KTRR/CTRR makes kernel `__TEXT_EXEC` permanently read-only in hardware after iBoot locks it** — so even with a kernel R/W + PPL bypass, static text patches like `KernelPanicResolver` / `KernelPPLTrustCacheResolver` / `boot-hybrid-sep` instruction rewrites cannot patch `__TEXT_EXEC` in place; they would have to be re-expressed as **pure data-structure / PPL page-table / remapped-text** primitives.

**Public primitive status for `iOS 18.7.12` (`22H390`) as of 2026-12-19:**
- **Dopamine** (`opa334/Dopamine`) supports `iOS 15.0 - 18.7.1` and `26.0 - 26.0.1` on A12/A13 (`UNTETHERED_BOOTCHAIN.md:40-42`) — **`18.7.12` (`22H390`) is explicitly excluded** (the `18.7.1` PPL/kernel bugs are patched in `18.7.12`).
- **Web search check (2026-12-19):** No public, verified kernel exploit, PPL bypass, or Dopamine support exists for `iOS 18.7.12` (`22H390`) on A12/A13 (`checkm8`/`palera1n` exclude A12+). Any site claiming a one-click `18.7.12` jailbreak is unverified/scam.

**Conclusion:** True semi-untethered hybrid iOS 27 on `iPhone11,6` (`22H390`) is **not currently feasible** from public primitives — both due to missing `22H390` kernel/PPL exploits and due to CTRR/KTRR + in-place SSV replacement.

---

## 3. Semi-Tethered Userspace Reboot Audit (`l8reboot`, `l8rebootui`, `pfwatch`, `l8boot`, `fw userspace-reboot`)

### 3.1 Live device inventory & verification (read-only)

| Artifact | Live path | Owner / Mode / Size | Local vs Device SHA-256 | Signing / Entitlements / Status |
| --- | --- | --- | --- | --- |
| `l8reboot` | `/usr/local/bin/l8reboot` | `0:0` `0755` `134,320` B (`Dec 18 16:33`) | `81d9bd46...ccf816e` (**MATCH** local `device/reboot/l8reboot` & pin) | Universal `arm64e+arm64`, `com.liter8.l8reboot`, `flags=0x2(adhoc)`, `codesign -v: OK`, 5 ents (`userspace-reboot`, `platform-application`, `no-container`, `AppBundles`, `AppDataContainers`). **Runs cleanly under A12 PPL!** |
| Pin file | `/private/var/root/.liter8/l8reboot.sha256` | `0:0` `0600` `65` B (`Dec 18 16:33`) | `81d9bd46...ccf816e` (**MATCH**) | Matches `pfwatch_reboot.h:281-300` (`uid==0`, `mode==0600`, `size in {64,65}`) |
| Wrapper | `<jbroot>/usr/bin/l8reboot` | `0:0` `0755` `196` B (`Dec 18 03:29`) | Exact match (`exec /usr/local/bin/l8reboot "$@"`) | RootHide-safe; note not on default Dropbear SSH `PATH` |
| `pfwatch` | `/usr/local/bin/pfwatch` | `0:0` `0755` `170,480` B (`Dec 18 16:33`) | `2a77b375...afa6a74` (**MATCH** local `device/photoforce/pfwatch`) | **Running** (`pid 44`, ppid `1`, started `7:40PM`). Logs `[pfwatch] target 2730 ensure exit 0`. |
| `l8boot` | `/usr/local/bin/l8boot` | `0:0` `0755` `169,168` B (`Dec 19 14:48`) | `90451b1e...1c96bf` (**MATCH** local `device/boothelper/l8boot`) | Executed at `19:40` boot; wrote `.lhook_enabled` and restarted `coreauthd`/`lsd`/`iconservicesagent`/`SpringBoard`. |
| `jbboot.sh` | `/usr/local/bin/jbboot.sh` | `0:0` `0755` `4,963` B (`Dec 18 16:32`) | `035d52ff...dc28b` (**MATCH** local `device/boot/jbboot.sh`) | `161` `=== jbboot start ===` entries in `/private/var/mobile/jbboot.log` (`34,438` B). |
| `l8rebootui.dylib` | `<jbroot>/usr/lib/TweakInject/l8rebootui.dylib` | `0:0` `0755` `202,912` B (`Dec 18 16:32`) | `6d8ff1d6...600609` (**MATCH** local & `payload-roothide`) | Universal `arm64e+arm64`, `@rpath/l8rebootui.dylib`, `com.liter8.l8rebootui`, `flags=0x2(adhoc)`, zero ents, links only `Foundation`/`CoreFoundation`/`libobjc`/`libSystem`. Loaded in `Preferences`. |
| `l8rebootui.plist` | `<jbroot>/usr/lib/TweakInject/l8rebootui.plist` | `0:0` `0644` `456` B (`Dec 18 16:32`) | Exact match (`Filter.Executables = ["Preferences"]`) | Scoped strictly to `Preferences`. |
| `.lhook_autoenable` | `<jbroot>/.lhook_autoenable` | `0:0` `0644` `0` B (`Dec 18 03:29`) | Present | Trusted root-owned regular file (`l8boot.c:496-504`). |
| `.lhook_enabled` | `<jbroot>/.lhook_enabled` | `0:0` `0644` `36` B (`Dec 19 19:40`) | Present (UUID redacted) | Armed by `l8boot` after `19:39:52` boot. |
| `RootHideConfig.plist` | `<jbroot>/var/mobile/Library/RootHide/RootHideConfig.plist` | `mobile:mobile` `0644` `271` B | `appconfig: { com.lemon.lvoverseas: true }` | `Preferences` is **not** blacklisted (`whitelistMode` absent; only 1 app blocked). |
| `etc/lhook.deny` | `<jbroot>/etc/lhook.deny` | `0:0` `0644` `34` B | `irisind`, `irisin-install`, `irisin-cli` | `Preferences` is **not** denied. |

**Live `l8reboot status` output:**
```text
JAILBROKEN
euid=0 lhook_session=on
rc=0
```

**Live `pfwatch.log` / `jbboot.log` / `launchd.log` verification of actual userspace reboot execution:**
- `/private/var/mobile/pfwatch.log` (`78,399` B): **0** lines matching `reboot` or `l8reboot`. PosterBoard repair is actively working (`[pfwatch] target 2730 ensure exit 0 (after 6 suppressed identical failures)`).
- `/private/var/mobile/.liter8-reboot-request`: absent.
- `/var/log/com.apple.xpc.launchd/launchd.log`: **0** lines matching `jbboot`, `l8reboot`, or `userspace reboot`.
- **Verdict:** `/usr/local/bin/l8reboot` executes cleanly for `status` under A12 PPL + `StaticTrustCache`, but **`reboot3(RB2_USERREBOOT)` has NOT yet been verified on hybrid iOS 27.2.1 (`24B156` `launchd` on `22H390` kernel)** (nor on `22H390` per `docs/runs/UNTETHERED_RUNBOOK.md:16-19, 288-301`).

*(Tip observed during SSH inspection: on RootHide, `<jbroot>/usr/bin/{grep,tail,head}` failed to open `/private/var/mobile/jbboot.log` and `CrashReporter/*.ips` with `No such file or directory`, whereas System `/bin/cat` read them cleanly — classic RootHide path-redirection interference when running jbroot coreutils on non-jbroot paths.)*

### 3.2 Concrete bugs and gaps identified in code & live state

1. **[HIGH] `device/sshrd_hybrid_transplant.sh:822` does not write or update `/mnt2/root/.liter8/l8reboot.sha256`.**
   - `sshrd_provision.sh:2340-2366` atomically creates and verifies `/mnt2/root/.liter8/l8reboot.sha256` (`0:0`, `0600`).
   - `sshrd_hybrid_transplant.sh:822` installs `/mnt1/usr/local/bin/l8reboot` (with entitlement tag `"reboot"`), and `grep l8reboot.sha256 device/sshrd_hybrid_transplant.sh scripts/device_hybrid_provision.py` returns **zero matches**.
   - **Impact:** On a fresh hybrid-only deploy (or after rebuilding `l8reboot` and re-running `sshrd_hybrid_transplant.sh`), `pfwatch` (`device/photoforce/pfwatch_reboot.h:259-335, 413`) and `fw userspace-reboot` (`scripts/device_userspace_reboot.py:259-298`) will fail closed with missing pin or SHA-256 mismatch. (Live device matches only because `sshrd_provision.sh` wrote the Dec 18 pin.)

2. **[HIGH — `UNVERIFIED` on iOS 27.2.1] `l8rebootui.dylib` Settings UI target (`PSGGeneralController`) and `Preferences` Seatbelt writability.**
   - `GeneralSettingsUI.framework` **moved** on iOS 27.2.1 (`24B156`) from `/System/Library/PrivateFrameworks/GeneralSettingsUI.framework` to `/System/Library/PrivateFrameworks/Settings/GeneralSettingsUI.framework` (verified in `dyld_shared_cache_arm64e.atlas` and live filesystem). `l8rebootui.m:606-607` uses `strstr(name, "/GeneralSettingsUI.framework/") != NULL`, which **still matches** the new path.
   - **However**, `GeneralSettingsUI.framework/Info.plist` now declares `"SettingsExperienceAttributes": { "FullyQualifiedSettingsExperienceName": "GeneralSettingsUI.GeneralSettings" }`, and `/Applications/Preferences.app/Preferences` embeds Swift symbols `GeneralSettingsListItemProvider` / `_TtC11SettingsApp31GeneralSettingsListItemProvider`. `l8rebootui.m:536` looks up **only** `objc_lookUpClass("PSGGeneralController")` and hooks legacy UIKit `PSListController` selectors (`specifiers`, `tableView:didSelectRowAtIndexPath:`, `performButtonActionForSpecifier:`). It has **no** SwiftUI `SettingsExperience` fallback, so if `24B156` replaced `PSGGeneralController` for **Settings > General**, the row will silently never appear.
   - In addition, `l8rebootui.m:120-126, 638-642` skips installing **all** hooks if `access("/private/var/mobile", W_OK | X_OK) != 0` (`/private/var/mobile` is `drwx--x--x mobile:mobile`, which depends on `24B156` `Preferences`'s Seatbelt profile allowing write/search).
   - **Live crash observation (`Preferences-2026-12-19-195402.ips`):** `Preferences` was killed with `CODESIGNING / Invalid Page` (`SIGKILL`, `KERN_PROTECTION_FAILURE at 0x0000000c0ebf8000`, faulting frame `[22] ?` above `-[NSConcreteMapTable setObject:forKey:]` <- `-[UIView _removeGeometryChangeObserver:]`) while `/usr/lib/lhook`, `libinjector.dylib`, `l8cdp.dylib`, `l8localauth.dylib`, and `l8rebootui.dylib` were loaded. The other two post-boot `Preferences` crashes (`195220.ips`, `194406.ips`) were `FRONTBOARD 0x8BADF00D` watchdog kills stuck in `SettingsCellularUI -[PSUICarrierSpaceManager capabilities]`. Note: `l8rebootui.dylib` itself uses pure ObjC `method_setImplementation` (no executable-page rewrite), and `GeneralSettingsUI` was **not** even in `usedImages` of those three crashes, so `195402.ips` is consistent with `22H390`'s missing `kernel-codesign-invalid` relaxation (`Sources/Liter8Core/Resolvers/Kernel/KernelCodeSigningResolver.swift:30-43`) / another injected hook rather than proven to be `l8rebootui`.
   - **Independent fallback still works without UI:** Creating `/private/var/mobile/.liter8-reboot-request` as `mobile` or `root` (`mode 0600/0644`, `nlink == 1`) triggers `pfwatch` within ~2 s (`pfwatch_reboot.h:48, 154-256`).

3. **[MEDIUM] `device/reboot/l8reboot.c:145-167` permanently disables `lhook_session` if `reboot3()` fails.**
   - `l8reboot.c:145` calls `unlink(enable_path)` before `reboot3(RB2_USERREBOOT)` at line `159`. If `reboot3()` returns non-zero (e.g., `EPERM` from `24B156` `launchd` or missing entitlement acceptance), `l8reboot` exits `1` without restoring `.lhook_enabled`, silently dropping tweak injection to `off` for the remainder of the boot.

4. **[MEDIUM — `UNVERIFIED` on hybrid `24B156`] Hybrid PID 1 re-exec ordering with `l8hybrid27.dylib` + `com.jbboot` + `l8boot`.**
   - `/usr/lib/.liter8-hybrid27-pid1` (on System volume) survives `reboot3()` — **required** so `24B156` `/sbin/launchd` receives early Jetsam `sysctlbyname` overrides (`hw.jetsam_properties_product_type`, `hw.mempath`) before `/private/var` mounts.
   - `<jbroot>/.lhook_enabled` is unlinked before `reboot3()`, disabling `l8hybrid27.dylib` and `TweakLoader.dylib` during early PID 1 re-exec until `com.jbboot` -> `l8boot` waits `SB_SETTLE_SECONDS` (`20` s, `device/boothelper/l8boot.c:94, 873-906`), re-publishes `.lhook_enabled`, and restarts `coreauthd`/`lsd`/`iconservicesagent`/`SpringBoard` (note: **not** `backboardd` — `l8boot.c:790-816`). Cold-boot `jbboot.log` confirms this sequence succeeded at `19:40`, but whether `24B156` `/sbin/launchd` cleanly re-execs PID 1 on a warm `22H390` kernel (`kern.bootsessionuuid` unchanged, Cryptex1 Preboot DSC already mapped, kernel personas/trustcaches resident, `ddiwatch`/`irisind`/`pfwatch` restarting) is **UNVERIFIED**.
   - **Also check `launchd_cache_loader` on `24B156`:** Confirmed working on cold boot (`launchd_cache_loader.log`: `Using unsecure cache: /System/Library/xpc/launchd.plist` -> `Cache sent to launchd successfully`), unverified whether `24B156` `launchd` re-runs `com.jbboot` after `RB2_USERREBOOT`.

5. **[LOW] RootHide `launchctl` double-prefixes `<jbroot>` in `jbboot.log`.**
   - `device/boothelper/l8boot.c:693-713` passes `<jbroot>/Library/LaunchDaemons/com.apple.atrun.plist` to `<jbroot>/usr/bin/launchctl bootstrap system <plist>`. Live `jbboot.log` records:
     `/var/containers/Bundle/Application/.jbroot-.../private/var/containers/Bundle/Application/.jbroot-.../Library/LaunchDaemons/com.apple.atrun.plist: Service is disabled` -> `Bootstrap failed: 119` (non-fatal; `us.diatr.shshd.plist`, `wiki.qaq.ighostvtd.plist`, and `wiki.qaq.irisind` still bootstrap).

6. **[LOW] `pfwatch.log.1` grew to 12.4 MB (`12,463,364` B, `Dec 17`).**
   - Current `pfwatch.m:38, 92-96, 205-217` rotates `pfwatch.log` at `256 KB` and suppresses repeated identical failures, while `pfwatch_reboot.h:79-101` (`pfwatch_open_safe_log_fd`) does not rotate (low impact since reboot logs are rare). The Dec 17 `.log.1` predates suppression or accumulated `could not uniquely resolve PosterFoundation globals` spam; live `pfwatch.log` is `78 KB`.

7. **[LOW] `scripts/device_userspace_reboot.py` minor hardening gaps (RootHide itself IS supported at lines `517-520, 665-671`).**
   - `lines 480-481, 505-507`: auto-starting `iproxy 2222:22` only triggers when `target_host == "localhost" and target_port == "2222"`, not `"127.0.0.1"`.
   - `lines 647, 659`: verifies `pfwatch` via substring `"pfwatch" not in ps_text` rather than matching executable basename `/usr/local/bin/pfwatch`; does not verify `ddiwatch`, `irisind`, `SpringBoard`, `lhook_session=on` after the 20 s `l8boot` settle, or `pfwatch` `ensure exit 0`.
   - `lines 311, 639`: reads the entire unrotated `/var/mobile/jbboot.log` (`161` starts / `34 KB` today; unbounded growth).
   - `Sources/Liter8CLI/FirmwareCommands.swift:839-863`: `fw userspace-reboot` properly forwards `--jb-mode` and `--check`.

---

## 4. Dual-Boot, APFS Snapshot Preservation & Portable Tether Alternatives

### 4.1 APFS root snapshot preservation (fakefs-style dual-boot)

- **What it would solve:** Leaving the stock `22H390` SSV rootfs snapshot (`com.apple.os.update-*`), `launchd.plist` + `.sig`, and `22H390` `Preboot` untouched — placing `24B156` hybrid rootfs + modified `launchd.plist` on a **separate APFS volume** (like `palera1n` fakefs, `UNTETHERED_NVRAM_AND_ONDISK.md:154`) — would allow a cold reboot (with `auto-boot=true`) to boot **clean stock `22H390` iOS** instead of panicking or stopping in Recovery.
- **What it does NOT solve:** It still requires **tethered pwn DFU (`usbliter8` + RP2350)** on every boot into hybrid `24B156`, because `boot-hybrid-sep` and DeviceTree/root-device redirection only exist in volatile DRAM.
- **Real costs & risks on `iPhone11,6`:**
  - Duplicates a ~7–8 GB System volume + ~14.4 GB `24B156` Preboot Cryptex DSC (huge storage overhead; must verify Data volume compatibility — **sharing one Data volume between iOS 18.7.12 and iOS 27.2.1 causes irreversible schema/database migrations**, e.g. Photos, Keychain, SQLite, Messages, SpringBoard, so a stock boot would likely break or wipe user data unless Data is also separated!).
  - `palera1n` explicitly warns against renaming SSV snapshots (`apfs_patch_rename` disabled under SSV to prevent recovery loops).
  - **Bottom line:** Useful only for a clean *stock fallback* if Data is also isolated (or for future semi-untethered readiness *if* a `22H390` exploit ever appears); **not** recommended as a quick workaround on a shared Data volume.

### 4.2 Standalone / portable RP2350 tether improvements (highest practical ROI today)

Since tethered `usbliter8` DFU is structurally unavoidable on `iPhone11,6` (`22H390`), reducing friction of the tether itself yields the best real-world improvement without weakening security or making false untether claims:

1. **Measure & close RP2350 DFU repeatability on `iPhone11,6` (`d331pap`):** `docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md:177` records that only 1 pwn pass succeeded before the 3-consecutive-pass bar was waived, so A12 transport reliability is still unmeasured. RP2040 remains `UNVERIFIED` on XS Max (`XS_MAX_RP2040_PORT_RESEARCH.md:20, 49`).
2. **Automate single-cable / portable dongle boot:** Today `usbliter8` requires entering DFU connected to a host, running the RP2350 exploit, and replugging to a Mac/PC running `usbliter8ctl` + `irecovery` (`UNTETHERED_BOOTCHAIN.md:65-69`). A small single-board host (e.g., Raspberry Pi Zero 2 W / Pi 4 / Android host or RP2350+USB mux box) preloaded with the `Ramdisk/` boot set (`iBSS.raw`, `iBEC.im4p`, `DeviceTree.im4p`, `SEP.img4`, `Kernelcache.im4p`, `StaticTrustCache`) eliminates carrying a Mac — though `--fresh-ticket` boots still require network access to `gs.apple.com` (whereas a pre-signed `apticket.im4m` bound to a fixed nonce only works if the nonce is preserved, and `d331pap` iBEC rotation/fresh-ticket behavior must be tested cleanly).
3. **Verify `reboot3(RB2_USERREBOOT)` as the primary no-tether recovery tool:** Once validated on hybrid `24B156`, a working userspace reboot handles tweak reloads, daemon crashes, and SpringBoard/system hangs **without** touching DFU or the RP2350.

---

## 5. Concrete Actionable Items (Prioritized)

1. **Fix `device/sshrd_hybrid_transplant.sh:822` (and `verify`) to write/verify `/mnt2/root/.liter8/l8reboot.sha256`** atomically (`0:0`, `0600`) matching `sshrd_provision.sh:2340-2366`, so hybrid-only deploys never break `pfwatch` / `fw userspace-reboot`.
2. **Operator-only discriminating test — validate `l8reboot` on live hybrid `24B156`** (do **not** run automatically):
   - Record pre-test `grep -c '^=== jbboot start ===$' /private/var/mobile/jbboot.log` via `/bin/cat` on host.
   - Run `/usr/local/bin/l8reboot` (or `liter8 fw userspace-reboot --work-dir <work> --board d331pap --jb-mode roothide`) and verify: (a) `24B156` `/sbin/launchd` accepts `reboot3(RB2_USERREBOOT)`, (b) Dropbear returns, (c) `jbboot.log` count increments `161 -> 162`, (d) `pfwatch` restarts and logs `ensure exit 0`, (e) `l8boot` re-arms `.lhook_enabled` after 20 s and restarts SpringBoard cleanly, (f) display/touch/USB/lockdown/pairing/keychain survive.
   - *(Optional separate test)* Validate `pfwatch` trigger via `touch /private/var/mobile/.liter8-reboot-request` (mode `0644`, `root` or `mobile`) and verify `.liter8-reboot-request` is unlinked before exec.
3. **Verify `l8rebootui.dylib` on iOS 27.2.1 (`24B156`) Settings > General:** Check live `oslog` for `l8rebootui: hooked PSGGeneralController` vs `request parent directory is not writable` (and inspect `GeneralSettingsUI` DSC class list for `PSGGeneralController` vs SwiftUI `GeneralSettings`). Add a SwiftUI/SettingsApp hook only if `PSGGeneralController` is actually gone or unused on `24B156`.
4. **Harden `device/reboot/l8reboot.c:145-167`:** Restore the previous `<jbroot>/.lhook_enabled` UUID if `reboot3()` returns non-zero (or check/unlink only after validating `reboot3` preconditions; note `lhook_session` cannot be restored if unlinked unless saved in memory first).
5. **Investigate `Preferences-2026-12-19-195402.ips` (`CODESIGNING / Invalid Page` at `0x0000000c0ebf8000`)** alongside the `22H390` missing `kernel-codesign-invalid` relaxation (note: coordinate with `@jb-roothide` / `@live-daemons` before touching PPL patches).
6. **Clean up minor issues:**
   - Fix `l8boot.c:693-713` RootHide `launchctl` double-prefixing (or skip disabled `com.apple.atrun.plist` cleanly).
   - Tighten `scripts/device_userspace_reboot.py`: match `127.0.0.1` alongside `localhost` for auto-`iproxy`, match `/usr/local/bin/pfwatch` executable instead of substring `"pfwatch"`, and read only the tail of `jbboot.log` (or add bounded rotation to `jbboot.sh`).
   - Optionally rotate/clear stale 12.4 MB `/private/var/mobile/pfwatch.log.1` on device (operator-only).
   - Document explicitly why `nvram auto-boot=false` is set on the live device and keep it intentional for safe Recovery fallback during hybrid testing.
7. **Defer APFS dual-boot / fakefs unless Data-volume isolation is also designed** — sharing `/private/var` between iOS 18.7.12 and iOS 27.2.1 risks corrupting user data.
8. **Hardware follow-up:** Complete the 3-consecutive-pass RP2350 DFU repeatability check on `iPhone11,6` (`d331pap`) and evaluate a portable RP2350 + SBC boot host if reduced desk tether is desired.
