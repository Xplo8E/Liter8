# Hybrid Port Gap Analysis: iOS 27 Userland on iOS 18.7.12 (`22H390`) A12 (`T8020`) Kernel

**Date:** 2026-12-18  
**Scope:** Engineering gap analysis for booting an **iOS 27 userland** (`rootfs`, `dyld_shared_cache`, Cryptexes, frameworks, `launchd`, daemons, `SpringBoard`, bootstrap/tweaks) on top of the **iOS 18.7.12 `22H390` A12 (`T8020`, `iPhone11,6` `d331pap` / `iPhone11,4` `d331ap`)** kernel and bootchain (`xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020`).

**Overall Assessment:** **ISSUES (Feasible with targeted shims, blocked today on missing `iPhone12,1` iOS 27 IPSW + critical kernel/userland gaps)**  
The A12 `22H390` (`T8020`, `PPL` + `StaticTrustCache`) and iOS 27 `n104ap` (`T8030`, `SPTM` + `TXM`) platforms share the same core `arm64e` ABI, `CodeDirectory` v2 SHA-256 trustcache layout (v2, 24-byte entries), APFS `AppCryptex` feature flags (`0x28`), and `dyld`/`libignition` Cryptex grafting model (`syscall #549 graftdmg`). However, **five hard blockers** will immediately halt boot, panic PID 1, or break userland execution unless addressed, and Liter8's single-IPSW orchestration cannot yet compose a dual-IPSW hybrid image.

---

## Executive Summary of Top Gaps

| Priority | Subsystem | Root Cause (Verified) | Boot / Runtime Consequence | Primary Engineering Fix |
| --- | --- | --- | --- | --- |
| **P0** | **`/sbin/launchd` Sysctls (`hw.jetsam_properties_product_type`, `hw.mempath`)** | `24A446` `launchd` (`0x10000f4b8`, `0x10000f5bc`) calls `_abort_with_reason(7, 1, ...)` if either sysctl is missing/fails; neither string exists in `22H390` `xnu-11417`. Also `22H390` kernel reports `hw.target=D331pAP` while an `n104ap` rootfs ships `N104` `JetsamProperties`. | **Guaranteed PID 1 crash -> kernel panic** before any daemon spawns. | Userland: patch/shim `launchd` + `lhook.dylib` constructor `sysctlbyname` interpose, OR Kernel: register both OIDs in a `22H390` kernel cave (`Liter8Core/Resolvers/Kernel/`) + stage matching `JetsamProperties` plist. |
| **P0** | **Cryptex1 Mounting, TSS & `dyld_shared_cache`** | `OS.dmg` contains **no** `dyld_shared_cache`; it lives in `Cryptex1,SystemOS`. Apple TSS will not sign `24A` `OS`/`Cryptex1` IM4Ms for `ChipID 0x8020`. `22H390` `make_cfw.py`/`restore_cfw.py` & `tss_proxy.py` require one matching `BuildManifest.plist`. | `dyld` (`libignition`) cannot `graftdmg` + `amfi_load_trust_cache` an unpersonalized iOS 27 `Cryptex1,SystemOS` on A12, failing before `launchd` runs Swift/ObjC dylibs. | Two-phase restore (`22H390` baseline) + SSHRD transplant of decrypted iOS 27 rootfs & unpacked `/System/Cryptexes/{OS,App}` while removing/omitting `cryptex1` canary so `__cryptex1_sniff_fire` skips `graftdmg`; OR patch `APFS::apfs_graft` + `AMFI::loadTrustCache` IM4M checks in `22H390` kernel. |
| **P1** | **Seatbelt / `Sandbox.kext` Op-Table Shift** | `22H390` `Sandbox` (`300.0`) defines **198** Seatbelt ops (`mpc_ops` `max_slot=334`, 158 non-zero); `24A446` defines **209** (`max_slot=337`, 173 non-zero), inserting 13 ops alphabetically starting at index `2` (`asr-parser-enter`, `file-graft`, `file-ungraft`, ...). `22H390` `boot-jit` uses `kernel-sandbox-compatibility` (patches only 6 `mpc_ops` slots). | Any iOS 27 compiled Seatbelt profile (`sandbox_init` / `__mac_syscall`) hits shifted op indices `>= 2` or out-of-bounds op IDs `>= 198`, risking daemon/container launch failures. | Extend `KernelSandboxResolver` on `22H390` to force-allow `sandbox_init` / profile evaluation / `proc_check_spawn` / `mach_lookup`, OR build a bytecode op-remapping shim. |
| **P1** | **VM Deferred Reclamation MIG Break & New Syscalls** | `24A446` changed MIG `4822`/`4823`/`4826`/`4827`, removed `4824`, added `4828`/`4829` (`mach_vm_deferred_reclamation_buffer_query`, `mach_vm_reallocate`), bumped `mach_vm_region_recurse` (`4815`) `max_reply_msg` `144 -> 152` (userland `infoCnt <= 0x15`), changed Trap `63` `nargs 0 -> 3`, and activated **9** new BSD syscalls (`pipe2`, `dup3`, `funmount`, `fchflagsat`, `getumask`, `aio_readv`, `aio_writev`, `fsctlat`, `guarded_ftruncate_np`). | `libsystem_kernel.dylib` calls matching these hit `ENOSYS` or MIG `MIG_BAD_ARGUMENTS` / `MIG_BAD_ID` (`-302`/`-303`). | Shims in `lhook`/interposed `libSystem` wrappers for the 9 BSD syscalls + deferred reclamation no-op/fallback; kernel check on `4815` `infoCnt` handling (`19` vs `21`). |
| **P1** | **`22H390` Missing `kernel-codesign-invalid` (JIT / `MSHookFunction`)** | Verified via `.build/release/liter8`: `ppl-allow-invalid` and `vm-map-protect` return no candidates on `22H390` (`vm-fault-cs-bypass` resolves at `0xf41edc`). | `boot-jit` omits PPL allow-invalid; inline code modification (`MSHookFunction`, RWX JIT pages) faults (`CODESIGNING / Invalid Page`). Only `__DATA,__interpose` + ObjC swizzling work. | Port `xnu-11417` `T8020` `pmap_create_options_internal` (`+0xc2`) & `vm_map_protect` bit-9 signatures to `KernelCodeSigningResolver.swift`. |

---

## 1. Bootchain, RootFS, APFS, Cryptex & Preboot Pipeline

### 1.1 Platform & Boot-Chain Asymmetry (`22H390` A12 vs `n104ap` iOS 27)

Verified in [IPSWManifest.swift](/Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Firmware/IPSWManifest.swift:476-520,845-973), [boot_artifacts.py](/Users/tretrauit/Documents/code/Liter8/scripts/boot_artifacts.py:17-89), and [device_boot.py](/Users/tretrauit/Documents/code/Liter8/scripts/device_boot.py:23-61):

| Component / Flag | `22H390` A12 (`d331pap` / `d331ap`) | iOS 27 A13 (`n104ap`, `24A446` / `24B156`) | Hybrid Port Implication |
| --- | --- | --- | --- |
| **SoC / Security Monitor** | `T8020` (`ChipID 0x8020`), **PPL (`PMAP_CS`)**, no SPTM/TXM (`optionalPassthroughFirmware: ["Ap,SecurePageTableMonitor", "PMP"]`). `BuildManifest` `ftap`/`ftsp`/`rfta`/`rfts` carry digests only, no file paths ([IPHONE11_4_22H390_PHASE_A.md](/Users/tretrauit/Documents/code/Liter8/docs/plans/IPHONE11_4_22H390_PHASE_A.md)). | `T8030` (`ChipID 0x8030`), **SPTM + TXM** (`Ap,TrustedExecutionMonitor`, `Ap,RestoreTrustedExecutionMonitor`). | Hybrid **must** boot with `22H390` LLB/iBSS/iBEC/DeviceTree/`kernelcache.release.iphone11`/SEP/Baseband; TXM plans are inert (`has_txm == False`). |
| **iBoot IM4P Compression** | `preservesIM4PCompression: true` (d331 iBoot halts on uncompressed iBEC payloads). | `preservesIM4PCompression: false` (default uncompressed). | Must keep `22H390` `iBSS`/`iBEC` with `preservesIM4PCompression: true`. |
| **Restore `iBEC` Patching** | `patchesRestoreIBEC: true` (default in `IPSWManifest.swift:166`; verified active in `22H390/work/context.json` and [ibec-restore-d331pap-22H390.json](/Users/tretrauit/Documents/code/Liter8/fixtures/22H390/d331pap/ibec-restore-d331pap-22H390.json:1-32)). | `patchesRestoreIBEC: true`. | Restore `iBEC` (`ibss.validate-asn1.*` + `ibec.recovery-nonce.preserve`) works identically on `22H390`. |
| **Normal-Boot TrustCache** | `normalBootUsesStaticTrustCache: true` — sends `StaticTrustCache.img4` (`trst`) from `boot_artifacts.py:58`. | `normalBootUsesStaticTrustCache: false` — sends `RestoreTrustCache.img4` (`rtsc`). | Hybrid must follow `22H390`'s `StaticTrustCache.img4` (`trst`) boot sequence; see Section 3 for TrustCache swapping vs PPL bypass. |
| **Kexts / SoC Firmware** | `247` kexts (includes `AppleT8020*`, `AGXG11P`, `AppleBasebandD101`/`D20`, `AppleMobileDispH11P`, `hfs.kext`). | `24A446` (`T8140`) has `323` kexts (no `hfs.kext`; adds Exclave/SPTM/TXM kexts & `AppleBasebandM20`). | Keep `22H390` kernelcache intact so all A12 SoC, GPU (`AGXG11P`), SEP (`AppleSEPManager`), and Intel baseband (`D101`/`D20`) drivers remain native. |

### 1.2 APFS, SSV & Cryptex Layout (`22H390` vs `24A446`)

Targeted read-only mounting and inspection of `22H390`'s decrypted `OS.dmg` (`/Users/tretrauit/Documents/code/firmware-research/22H390/os-dec/094-32673-046.dmg`, `7,736,393,728` B) and `24A446`'s `RestoreRamDisk` (`ramdisk27.dmg`, `243,269,632` B) + `Cryptex1,AppOS` (`043-69297-793.dmg`, `16,777,216` B) established:

1. **Both builds store `dyld_shared_cache_arm64e` inside `Cryptex1,SystemOS`, not inside `OS.dmg`:**
   - Mounted `22H390 OS.dmg` `/System/Library/Caches/` contains only `com.apple.factorydata` and `com.apple.kernelcaches` — **no** `com.apple.dyld/`.
   - Mounted `22H390 OS.dmg` `/System/Cryptexes/` contains two symlinks into Preboot:
     - `/System/Cryptexes/OS -> ../../private/preboot/Cryptexes/OS`
     - `/System/Cryptexes/App -> ../../private/preboot/Cryptexes/App`
   - `24A446` `dyld` and `launchd` add a third optional **Supplemental Cryptex** path: `/System/Cryptexes/Supplemental/` (`System/Cryptexes/Supplemental/System/Library/LaunchDaemons`, `supplemental.dmg.trustcache`), guarded by `_eligible_for_supplemental_cryptex` and `failed to graft optional cryptex: %s, continuing` (non-fatal if absent).
2. **APFS container / volume compatibility (`AppOS` verified; `SystemOS`/`OS` partially unverified):**
   - Inspecting raw APFS superblocks (`NXSB` / `APSB`):
     - `22H390 Cryptex1,AppOS` (`094-32850-046.dmg`, `AppCryptex`): `features=0x2`, `readonly_compat=0x0`, `incompatible_features=0x28`, 4K blocks, `Sealed: Yes`.
     - `24A446 Cryptex1,AppOS` (`043-69297-793.dmg`, `AppCryptex`): **identical** flags (`features=0x2`, `readonly_compat=0x0`, `incompatible_features=0x28`, 4K blocks, `Sealed: Yes`).
   - However, `com.apple.filesystems.apfs` jumped from version **`2332.140.13`** (`22H390`) to **`3288.2.1`** (`24A446`), introducing new kernel strings: `"Graft of an unsealed image (volume type: %d) is not allowed"`, `SYSTEM_GRAFT_4K_OBJS` (vs `GRAFT_4K_OBJS` in `22H390`), `image4v2_trust_evaluate`, `validate_root_hash`, and `authapfs_hash.c`.
   - **Verified gap:** We did **not** decrypt the `2.3 GB` `24A446 SystemOS` (`043-70113-711.dmg.aea`) or `8.8 GB` `OS` (`043-69462-662.dmg.aea`); whether iOS 27 `SystemOS` or `OS` DMGs set new APFS `incompatible_features` bits rejected by `22H390` `APFS 2332.140.13` during `mount`/`apfs_graft` (or `SYSTEM_GRAFT_4K_OBJS` format differences) requires a one-time `APSB` header check on `n104ap` `SystemOS`/`OS` DMGs. (If files are copied onto a `22H390`-formatted APFS volume rather than grafting the raw iOS 27 DMG, any on-disk APFS format drift is eliminated.)
3. **SSV Bypass Already Covers Unsealed RootFS:**
   - [KernelPanicResolver.swift](/Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelPanicResolver.swift:18-24) already resolves all four SSV/data-protection panic guards on `22H390` (`root-snapshot`, `seal-broken`, `rootvp-authentication`, `unencrypted-data-volume`).

### 1.3 How `dyld` (`libignition`) Grafts Cryptexes — And How a Hybrid Bypasses Personalized `Cryptex1,Ticket`

Disassembly of `24A446 /usr/lib/dyld` (`_cryptex_open` at `0x885bc`, `__graft_fire` at `0x88250`, `_cryptex_graft` at `0x88e30`, `_cryptex_load_trust_cache` at `0x892b8`, `__cryptex1_sniff_fire` at `0x8997c`, `_graftdmg` at `0x573e8`) reveals the exact early-boot Cryptex initialization inside PID 1 (`/sbin/launchd`):

1. Because `24A446 /sbin/launchd` links `libSystem.B.dylib`, `libobjc.A.dylib`, `libc++.1.dylib`, `libswiftCore.dylib`, `libswiftDarwin.dylib`, `libswiftDispatch.dylib`, etc. (verified via `otool -L`), `dyld`'s built-in `libignition` (`Darwin Ignition Sequence Version 1.0.0`, `libignition-64~19679` vs `libignition-56~62681` in `22H390`) **must** make the `dyld_shared_cache_arm64e` available **before** `launchd`'s Mach-O dependencies resolve.
2. In standard sealed boot, `__cryptex1_sniff_fire` calls `fstatat64(..., "cryptex1", ...)`. If present, `__graft_fire` runs `_cryptex_open` -> `_cryptex_load_trust_cache` (calling `_amfi_load_trust_cache` with `trustcache` + `chosen im4m`) -> `_cryptex_graft` -> BSD syscall `#549` **`graftdmg`** (`dmg`, `seal im4p`, `chosen im4m`, graft point `/private/preboot/Cryptexes/{OS,App}`).
3. **Why Apple TSS Blocks Standard `Cryptex1` on A12:** As shown in [vendor/idevicerestore/src/restore.c](/Users/tretrauit/Documents/code/Liter8/vendor/idevicerestore/src/restore.c:3584-3675), `Cryptex1,Ticket` (`chosen im4m`) is personalized via TSS using `ApChipID`, `ApBoardID`, ECID, and the `Cryptex1` digests from `BuildManifest.plist`. Apple's TSS server only signs `22H390` `Cryptex1` digests for `ApChipID 0x8020` (`iPhone11,6`), **never** iOS 27 `Cryptex1` digests.
4. **Two Viable Engineering Paths for Cryptex1 / `dyld_shared_cache`:**
   - **Path A — Unpacked Preboot/RootFS Cryptex (Recommended Initial Bring-Up, Minimal Kernel Surface):**
     Notice `__cryptex1_sniff_fire` (`0x899ec-0x899f4`) returns cleanly (`w0 = 8`) when `fstatat64(..., "cryptex1")` returns `ENOENT`, and `_cryptex_load_trust_cache` (`0x89348-0x893c4`) logs `"cryptex already available; skipping trust cache load"` when no rooted trustcache descriptor needs loading. Extracting the decrypted contents of iOS 27 `Cryptex1,SystemOS` directly into `/private/preboot/Cryptexes/OS` (referenced by `/System/Cryptexes/OS`) and `Cryptex1,AppOS` into `/private/preboot/Cryptexes/App` (keeping the `cryptex1` canary absent and relying on `22H390`'s `KernelPPLTrustCacheResolver` + `KernelAMFIResolver` so every Mach-O in the unsealed shared cache and binaries is trusted without `trcs`/`trca` or `chosen im4m`) bypasses `graftdmg` + `Image4` Cryptex verification entirely. *(Caveat: requires verifying on hardware/with full `dyld` trace that `dyld` maps an unpacked `/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e` cleanly without `com.apple.root.cryptex` xattr when `cryptex1` canary is absent, and that `24A` `com.apple.security.cryptexd` does not stall or reboot if no sealed DMG is grafted.)*
   - **Path B — Kernel-Patched `graftdmg` + `AMFI::loadTrustCache` Bypass:**
     Alternatively, store the raw iOS 27 `SystemOS`/`AppOS` APFS DMGs in Preboot and patch `22H390`'s `APFS::apfs_graft` / `AppleImage4` (`validate_root_hash` / `chosen im4m` check) and `AMFI::loadTrustCache` in `kernelcache.release.iphone11` so `22H390` accepts unpersonalized `im4m`s or skips manifest verification for Cryptexes (plus check `SYSTEM_GRAFT_4K_OBJS` vs `GRAFT_4K_OBJS` format compatibility).

### 1.4 Hybrid Restore / CFW / Provisioning Pipeline Architecture

Current Liter8 orchestration is single-IPSW by construction:
- [FirmwareWorkflowContext.swift](/Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Firmware/FirmwareWorkflowContext.swift) selects **one** non-research Erase identity from a single `BuildManifest.plist`.
- [make_cfw.py](/Users/tretrauit/Documents/code/Liter8/scripts/make_cfw.py:11-74) patches `iBSS`, `iBEC`, `RestoreDeviceTree`, `RestoreKernelCache`, and `RestoreRamDisk` from that single IPSW and leaves `OS` / `Cryptex1` untouched.
- [restore_cfw.py](/Users/tretrauit/Documents/code/Liter8/scripts/restore_cfw.py:74-138) runs `tss_proxy.py` + `idevicerestore -e -y`, which ASR-images `OS` and sends `Cryptex1` TSS requests matching that manifest.
- [rootfs.py](/Users/tretrauit/Documents/code/Liter8/scripts/rootfs.py) and [device_provision.py](/Users/tretrauit/Documents/code/Liter8/scripts/device_provision.py:143-200) hard-validate four identity guards (`LITER8_LAUNCHD_SHA`, `LITER8_LAUNCHD_CACHE_SHA`, `LITER8_LAUNCHD_CACHE_DAEMONS`, `LITER8_SETUP_METHODS`) exported from the single selected `DeviceWorkflowProfile`.

**Recommended Hybrid Pipeline (Split Hardware-Base vs Userland-Donor):**
1. **Stage 1 — Baseline Hardware Restore (`22H390` IPSW):**
   Run standard `fw prepare` -> `make-cfw` -> `restore-cfw` using `iPhone11,6` `22H390` (`d331pap`) so NAND partitioning, NVMe/ANS2, Preboot/xART/RecoveryOS, Baseband, and `SEPOS` provisioning match A12 hardware cleanly under valid `22H390` TSS (or `tss_proxy.py` cache).
2. **Stage 2 — Donor RootFS + Cryptex Transplant via `22H390` SSHRD:**
   Boot `22H390` SSHRD (`boot-rd` using `22H390` kernel + ramdisk + `d331pap` DeviceTree), decrypt iOS 27 `n104ap` (`iPhone12,1`) `OS.dmg.aea` + `Cryptex1,SystemOS.dmg.aea` + `Cryptex1,AppOS.dmg` on the host, and transplant:
   - iOS 27 RootFS onto the APFS System volume (using `asr` / APFS snapshot replace / `rsync` preserving permissions, symlinks, firmlinks, and data-protection classes; **create/retire APFS root snapshot only after userland fixups**).
   - Unpacked iOS 27 `Cryptex1,SystemOS` & `Cryptex1,AppOS` onto `/mnt6/Cryptexes/{OS,App}` (`Preboot`, removing/avoiding the `cryptex1` `libignition` trigger if using Path A).
   - **Device-specific System overlays that MUST remain A12-compatible or be adapted on the hybrid rootfs:**
     - `JetsamProperties`: `22H390` `OS.dmg` ships `com.apple.jetsamproperties.{D321,D331,D331p}.plist` matching `hw.target=D331pAP`, whereas `n104ap` only ships `com.apple.jetsamproperties.N104.plist`. Either symlink/copy `N104.plist` to `com.apple.jetsamproperties.D331p.plist` (or return `"N104"` from a `hw.jetsam_properties_product_type` shim!).
     - Hardware calibration / display / SEP / cellular daemons (`FactoryData` lives under `/private/var/hardware/FactoryData` from `22H390` restore, **preserve Data/Hardware partitions!** — never erase `Preboot` pairing/calibration files during rootfs swap). Note baseband/SEP/GFX/thermal userland plugin compatibility (`AGXG11P` Metal driver in `dyld_shared_cache` vs iOS 27 userland `Metal`/`IOAccelerator` expectations!) is **outside this report** (covered by sibling GFX/SEP compatibility analysis) and flagged as requiring verification.
3. **Stage 3 — Hybrid Provisioning (`device_provision.py` / `sshrd_provision.sh`):**
   - Split profile guards in Swift (`FirmwareWorkflowContext` / `DeviceWorkflowProfile` hybrid mode): bootchain/kernel resolvers validate against **`22H390` (`d331pap`)**, while `device_provision` validates `launchdSHA256`, `launchdCacheSHA256`, `launchdCacheDaemonCount`, and `setupControllerMethodCount` against the **iOS 27 `n104ap` profile** (e.g., `24A446`: `launchd` `c640246d...`, `launchdCacheDaemonCount` `729`, `setupControllerMethodCount` `66`; `24B156`: `launchd` `0776cff2...`, `launchdCacheDaemonCount` `732`, `setupControllerMethodCount` `64`).
   - Run `userland_fixups.py`, `patch_launchd.py` + `resign_pagehashes.py`, `patch_launchd_cache.py` (`Dropbear` + `com.jbboot`), `patch_setup.py`, and bootstrap (`bootstrap_1900.tar.zst` / `roothide`). Note `24A446 /sbin/launchd` (RamDisk copy inspected) has `48` bytes header slack vs `16` bytes on `22H390` `launchd` — verify slack on `n104ap` OS `launchd` before deciding whether `--reclaim-metadata` is needed.
4. **Stage 4 — Normal Boot (`device_boot.py`):**
   Boot `22H390` `iBSS`, `iBEC` (boot-args: `-v debug=0x2014e launchd_unsecure_cache=1 wdt=-1` + optional `serial=3`), `22H390` DeviceTree (`normal` / `normal-sep`), `22H390` `StaticTrustCache.img4` (`trst`, plus any patched `22H390` passthrough firmware + SEP), and hybrid-patched `22H390` `kernelcache.release.iphone11`.

---

## 2. XNU Syscalls, Mach Traps, MIG, `sysctl`, Seatbelt & ABI Diffs

All kernel binary measurements below come directly from comparing:
- **`22H390` (`KC18`):** `/Users/tretrauit/Documents/code/firmware-research/22H390/fixture-root/offsets/22H390/kernelcache.release.iphone11.bin` (`58,114,048` B; `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020`, `230` fileset Mach-Os)
- **`24A446` (`KC27`):** extracted from `/Users/tretrauit/.vphone/ipsws/iPhone17_3_27.0.1_24A446_Restore-1c2c1e8da8de.ipsw` (`77,987,840` B decompressed; `Darwin Kernel Version 27.0.0: Thu Aug 13 21:39:16 PDT 2026; root:xnu-13432.2.10~2/RELEASE_ARM64_T8140`, `305` fileset Mach-Os)

*(Note: Per [FirmwareProfile.swift](/Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Profiles/FirmwareProfile.swift:234-237), `n104ap` `24A446` runs `xnu-13432.2.10~2/RELEASE_ARM64_T8030` from the exact same `xnu-13432.2.10~2` source tag; later 27.2 builds such as `24B119`/`24B156` run `xnu-13432.40.144...~` and could add further diffs not measured here.)*

### 2.1 BSD Syscalls (`sysent`, `nsysent = 558` in Both Kernels)

Comparing `ipsw kernel syscall` across indices `0..557`: **9 slots** changed from `nosys` in `22H390` (`xnu-11417`) to active syscalls in `24A446` (`xnu-13432`), and **all 9 are verified exported** in `24A446` `/usr/lib/system/libsystem_kernel.dylib` (`nm -gU`):

| Syscall # | `22H390` (`xnu-11417`) | `24A446` (`xnu-13432`) Signature | Risk & Resolution |
| --- | --- | --- | --- |
| `148` | `nosys` | `int pipe2(int *fildes, int flags)` | **High if called** (modern POSIX/Swift/LLVM runtimes use `pipe2(..., O_CLOEXEC)`). Calling `nosys` on XNU returns `ENOSYS` and delivers `SIGSYS` if not handled! Fix in **userland interposer** (`pipe` + `fcntl(F_SETFD, FD_CLOEXEC)` + `O_NONBLOCK` if `0x4`) or **kernel `sysent[148]` cave** in `Liter8Core/Resolvers/Kernel/`. |
| `149` | `nosys` | `int sys_dup3(u_int from, u_int to, int flags)` | **Medium–High.** Userland shim (`dup2` + `fcntl(F_SETFD, FD_CLOEXEC)`, enforcing `from != to -> EINVAL`) or kernel `sysent[149]` cave. |
| `164` | `nosys` | `int funmount(int fd, int flags)` | **Medium** (storage/mount daemons). Interpose via `fstatfs` + `unmount(mntonname, flags)` or kernel cave. |
| `214` | `nosys` | `int fchflagsat(int fd, char *path, int flags, int flag)` | **Medium** (APFS/installd/restore/container daemons). Userland shim via `openat` + `fchflags` (or `lchflags`) or kernel cave. |
| `215` | `nosys` | `int getumask(void)` | **Low–Medium.** Trivial `umask` save/restore shim or kernel `sysent[215]` cave reading `p_fd->fd_cmask`. |
| `246` | `nosys` | `int aio_readv(user_addr_t aiocbp)` | **Low.** Vector AIO; implement fallback over `preadv`/single `aio_read` or inspect whether any iOS daemon calls `_aio_readv`. |
| `247` | `nosys` | `int aio_writev(user_addr_t aiocbp)` | **Low.** Same as `aio_readv`. |
| `249` | `nosys` | `int fsctlat(int fd, const char *path, u_long cmd, caddr_t data, u_int options)` | **Medium** (APFS `fsctl` relative to dirfd, e.g., `cryptexd`/`containermanagerd`). Userland shim via `openat(..., O_SEARCH/O_RDONLY)` + `ffsctl` or kernel cave. |
| `352` | `nosys` | `int guarded_ftruncate_np(int fd, const guardid_t *guard, off_t length)` | **Medium** (`SQLite`/Foundation guarded FD writes). Userland shim or kernel cave forwarding to `ftruncate` after guard check. |

*(Note: `549 graftdmg` and `555 ungraftdmg` already exist with identical argument counts in `22H390`.)*

### 2.2 Mach Traps (`mach_trap_table`, 128 Entries `0..127` in Both)

Comparing `ipsw kernel mach`:
- **Trap `[63] mach_vm_reclaim_update_kernel_accounting_trap`:**
  - `22H390`: `0xfffffff007ed4c64` (`kern_invalid`, `munge=0x0`, `nargs=0`)
  - `24A446`: `0xfffffff00ab7ea70` (`munge=0xfffffff00ad701d8`, **`nargs=3`**)
  - Impact: tied to the deferred memory reclamation subsystem changed below (`libsystem_malloc` / `libsystem_kernel`).
- **`mach_msg2_trap` (`-47` / `0x2f`):** Exists in both `22H390` and `24A446` (`libsystem_kernel.dylib` `_mach_msg2_trap`: `mov x16, #-0x2f; svc #0x80`). **Unverified hypothesis:** check whether `24A446` `mach_msg2_internal` passes any new `MACH64_MSG_OPTION_*` bits rejected with `MACH_SEND_INVALID_OPTIONS` / `KERN_INVALID_ARGUMENT` by `22H390` `xnu-11417`.

### 2.3 MIG Subsystems & Wire ABI Mismatches (`ipsw kernel mig`)

Exact `mig_18.txt` vs `mig_27.txt` diffs reveal **breaking wire-format changes** in core VM/allocation MIG routines:

| Subsystem / MIG ID | `22H390` (`xnu-11417`) | `24A446` (`xnu-13432`) | Verified Userland Call & Consequence on `22H390` |
| --- | --- | --- | --- |
| **`mach_vm` `4815` (`_Xmach_vm_region_recurse`)** & **`vm32_map` `3821`/`3822`** | `argc=06`, `max_reply_msg=144` (`vm32`: `136`) | `argc=06`, **`max_reply_msg=152`** (`vm32`: `144`) | Disassembly of `24A446 libsystem_kernel.dylib` `_mach_vm_region_recurse` (`0x1c28`) clamps `*infoCnt` to **`0x15` (`21` words = `84` B)** vs iOS 18's `19` words (`76` B, `+8` B). If iOS 27 `dyld`/`libmalloc` passes `count = 21` and `22H390` checks `count > 19` (`KERN_INVALID_ARGUMENT`) or leaves the extra 2 `uint32_t` fields uninitialized, region queries fail or read stack garbage. Needs check of `KC18` `0xfffffff007f1d5c8` + userland interpose clamping `*infoCnt <= 19` & zeroing trailing 8 bytes. |
| **`mach_vm` `4822` (`deferred_reclamation_buffer_init`)** | `argc=04`, `max_reply_msg=52` | **`argc=05`**, `max_reply_msg=60` | Verified in `24A446 libsystem_kernel.dylib` (`0x297b8`): sends `msgh_id=0x12d6 (4822)`, `send_size=0x28 (40)` bytes with two `w3,w4` fields at `[sp+0x20]`, expecting `rcv_size=0x3c (60)`. **`22H390` XNU (`argc=04`) rejects this with `MIG_BAD_ARGUMENTS` (`-302`)!** Called by `_mach_vm_reclaim_ring_allocate` (`libsystem_malloc` deferred free ring!). |
| **`mach_vm` `4823` (`deferred_reclamation_buffer_synchronize`)** | `argc=02`, `max_reply_msg=44` | **`argc=04`**, `max_reply_msg=60` | Verified in `24A446` (`0x29924`): `msgh_id=0x12d7 (4823)`, `send_size=0x24`, `rcv_size=0x3c`. **`22H390` rejects (`-302`)!** |
| **`mach_vm` `4824`** | `_X...update_reclaimable_bytes` (`argc=03`) | **Removed in 24A446** | Present only in `22H390`. |
| **`mach_vm` `4826` & `4827`** | `4826`: `argc=02, max_reply=44`; `4827`: `max_reply=4144` | `4826`: **`argc=04, max_reply=60`**; `4827`: **`max_reply=8240`** | `4826` (`_mach_vm_deferred_reclamation_buffer_resize` at `0x29a94`, `msgh_id=0x12da`) **fails with `-302`** on `22H390`. |
| **`mach_vm` `4828` & `4829`** | **Absent** | `4828` (`argc=03, max_reply=60`), `4829` (`argc=12, max_reply=52`) | `4828` is `_mach_vm_deferred_reclamation_buffer_query` (`0x29e64`, `msgh_id=0x12dc`); `4829` is `_kernelrpc_mach_vm_reallocate`. **Both return `MIG_BAD_ID` (`-303`) on `22H390`.** |
| **Other new/removed MIG IDs** | Absent: `235` (`mach_host`), `2815` (`_Xio_service_open`?), `2891`, `3632`/`3633` (`thread_act`), `3833` (`vm32`), `4903`/`4904` (`memory_entry`), `866900..866902`. Present: `4006`/`4008`. | Present (`2815` `_Xio_service_open` `argc=09, max_reply=4160`, `4903`/`4904` `mach_memory_entry_get_page_counts` / `region_info`, `866900` Exclaves/new subsys). | Any daemon calling `mach_memory_entry_get_page_counts`, `mach_memory_entry_region_info`, or new `mach_host 235` / `IOServiceOpen 2815` gets `MIG_BAD_ID` on `22H390` unless shimmed or unused on A13 `n104ap`. |

**Critical `libmalloc` / `libsystem_kernel` Hypothesis to Test Immediately:** When `mach_vm_deferred_reclamation_buffer_allocate` returns `MIG_BAD_ARGUMENTS` (`-302`) from `22H390` XNU, does `24A446` `libsystem_malloc` gracefully fall back to synchronous `madvise(MADV_FREE)` (making a `MIG` error non-fatal) or `os_crash`? Even if `libmalloc` aborts on `-302`, a clean **userland interposer** (`__DATA,__interpose` in `lhook`/shared shim, or patching `mach_vm_reclaim_ring_allocate` to immediately return `KERN_NOT_SUPPORTED` / disable deferred reclamation if `libmalloc` accepts `NOT_SUPPORTED`, or wrapping `allocate`/`flush`/`resize`/`query` to no-op/`madvise`) avoids modifying `22H390` XNU's VM allocator! Similarly, `mach_vm_reallocate` (`0x1ffd8`) can fall back to `mach_vm_allocate` + `memcpy` + `mach_vm_deallocate` in a userland shim.

### 2.4 `sysctl` OIDs — Verified PID 1 Panic (`hw.jetsam_properties_product_type` & `hw.mempath`)

Inspecting `24A446 /sbin/launchd` (`otool -tV`) and matching C-string OIDs directly against `KC18` (`22H390`) vs `KC27` (`24A446`) revealed the **single most immediate PID 1 crash**:

```asm
; 24A446 /sbin/launchd (JetsamProperties loader):
0x10000f4b4: ldr   x8, [x25, #0xff0]         ; cached sysctl "hw.jetsam_properties_product_type"
0x10000f4b8: cbz   x8, 0x10000f680           ; -> "sysctl hw.jetsam_properties_product_type was not set"
...                                          ;    -> bl 0x10005c79c -> bl 0x10005c994 (_abort_with_reason(7, 1, ...))
0x10000f5a4: add   x8, x8, #0x65             ; "hw.mempath"
0x10000f5bc: bl    _sysctlbyname             ; write selected plist path into kernel
0x10000f5c0: cbnz  w0, 0x10000f68c           ; -> "Failed to set hw.mempath" -> _abort_with_reason(7, 1, ...)
```

Both `jetsam_properties_product_type` and `mempath` are **verified `False` in `22H390` XNU** and `True` in `24A446` XNU. In PID 1, `_abort_with_reason(OS_REASON_LAUNCHD=7, 1, ...)` immediately panics XNU (`"Attempted to kill init"`).

Complete verified `sysctl` / OID comparison (`22H390` vs `24A446` raw binary strings + `dyld`/`launchd` `otool -tV` checks):

| `sysctl` / Kernel Token | In `22H390` | In `24A446` | Consumer & Verified Behavior | Recommended Handling |
| --- | --- | --- | --- | --- |
| `hw.jetsam_properties_product_type` | **No** | **Yes** | **`launchd`**: **`cbz` -> PID 1 `_abort_with_reason` panic**. | **Mandatory:** Patch check/populate in `launchd` (or `lhook` `sysctlbyname` interpose returning `"D331p"` / `"N104"` matching staged plist) **AND/OR** register OID in `22H390` kernel cave (`Liter8Core/Resolvers/Kernel/`). |
| `hw.mempath` | **No** | **Yes** | **`launchd`**: **`cbnz` -> PID 1 `_abort_with_reason` panic**. | **Mandatory:** NOP/skip `cbnz` in `launchd` (or return `0` in `sysctlbyname("hw.mempath", ...)` interpose, or stub writable sysctl in `22H390` kernel). |
| `kern.userspacerebootpurpose`, `kern.userspacereboottime` | **No** | **Yes** | **`launchd`** (`0x10001624c..0x100016274`) writes these during userspace reboot (`l8reboot` -> `reboot3(RB2_USERREBOOT)`). | Return `0` on `sysctlbyname` interpose or ignore failure; verify `0x10001624c` does not check return value (disassembly shows return values from `0x10005ba44` at `0x10001625c`/`0x100016274` are NOT checked before `bl 0x100016280`). |
| `hw.optional.arm.caps` | *Leaf `caps` present; parent check unconfirmed* | **Yes** (`caps` present) | **`dyld`** (`0x53734..0x5376c`): `cbz w0, 0x53770` — gracefully returns `(0, 0)` on error. | Low risk (graceful fallback in `dyld`); check `sysctlbyname("hw.optional.arm.caps")` in `libSystem` if userland assumes non-zero caps. |
| `security.mac.img4.ignition_blob` | **Yes** (`ignition_blob`) | **Yes** | **`dyld`** (`0x239b4..0x239f4`): tolerates `ENOENT` (`w8 == 2`). | Already present in `22H390`; safe. |
| `vfs.generic.apfs.edt_fstab` | **Yes** (`edt_fstab`) | **Yes** | **`dyld`** (`0x8a178..0x8a1e0`): halts only on invalid errno `>= 0x6b`, handles `0`/`ENOMEM`. | Already present in `22H390`; ensure `22H390` DeviceTree / APFS `edt_fstab` entries match expected Cryptex/Preboot roles. |
| `kern.osversion`, `kern.osproductversion`, `kern.osrelease`, `hw.target`, `hw.product` | **Yes** (reports `22H390` / `18.7.12` / `24.6.0` / `D331pAP` / `iPhone11,6`) | **Yes** (reports `24A446` / `27.0.1` / `27.0.0`) | **`launchd`, frameworks, Gestalt/MobileGestalt, apps, Daemons.** Version mismatch causes runtime checks (`NSOperatingSystemVersion`, `os_variant`, daemons) to see **iOS 18.7.12 kernel** under iOS 27 userland. `KernelIdentityResolver` currently only mutates `/RELEASE_ARM64_` -> `/PATCHED_ARM64_`. | **Kernel or Userland Policy Decision:** Spoof `kern.osversion` (`24A446` etc.) & `kern.osproductversion` (`27.0.1` etc.) in `22H390` kernel (`osversion`/`osproductversion` buffers) OR in `lhook` `uname`/`sysctl` interposer (keeping `hw.target` consistent with DeviceTree/JetsamProperties!). Note changing `sysctl` in kernel is cleaner for `uname(3)` / `sysctlnametomib` callers before `lhook` injection enables. |
| `pqc_codesigning_enabled`, `guard_objects_enabled`, `reclaim_min_bytes`, `reclaim_threshold_bytes`, `vm_map_user_range_{debug,default,heap,large_file}`, `static_if_abi`, `FEAT_MTE_NO_ADDRESS_TAGS`, `sptm_init`, `txm_bootstrap`, `txm_complete`, `sk_bootstrap`, `sk_complete`, `xnu_bootstrap`, `ctrr_type`, `freezer_swap_enabled`, `rage_inode`, `rage_purgeable_extents`, `proc_activity_bitmaps`, `dp_eval_count`, `dp_policies_changed` | **No** | **Yes** | Various iOS 27 subsystems (`SPTM`/`TXM`/Exclave boot flags, freezer swap, VM range/reclaim tunables, `PQC` sysctl). | Mostly optional/diagnostic unless queried by `SpringBoard`/daemons; verify `dasd`/`runningboardd`/`Memory` daemons on `24A446` `SystemOS`/`OS`. |
| `kern.syscall_rejection_masks`, `vfs.pivot-root` | **No** | **No** (string literal in `launchd` only; not registered as OID string in `KC27`) | `launchd` references string literals (`com.apple.private.vfs.pivot-root` / Jetsam/sandbox keys). | Verify whether queried unconditionally or gated on availability. |

*(Correction check: `ptrauth_enabled`, `entitled_max_task_pmem`, `sme_max_svl_b`, and `cputhreadtype` were verified **`True` in both `22H390` and `24A446`**.)*

### 2.5 Seatbelt / `Sandbox.kext` Operations & `mpc_ops` Drift

Direct extraction from `com.apple.security.sandbox` (`__TEXT.__cstring` and `__DATA_CONST` `mpc_ops`) shows a **major structural incompatibility** beyond Liter8's existing patch plan:

1. **MACF `mpc_ops` Table Growth:**
   - `22H390`: `mpc_ops` at `0xe196e8`, `max_slot=334`, `158` non-zero hooks.
   - `24A446`: `mpc_ops` at `0x13b93b8`, `max_slot=337`, `173` non-zero hooks.
   - Slots populated **only in `24A446`**: `[2, 3, 56, 57, 58, 76, 78, 81, 90, 159, 168, 199, 335, 336, 337]`.
2. **Seatbelt Policy Operation Table Shift (Alphabetical Re-indexing):**
   - `22H390` `Sandbox.kext` defines **198** Seatbelt operations (`[0]=default, [1]=appleevent-send, [2]=authorization-right-obtain, ...`), matching its built-in `1,818,817`-byte (`0x1bc0c1`) `(__TEXT, __const)` precompiled platform profile bundle.
   - `24A446` `Sandbox.kext` defines **209** Seatbelt operations (`[0]=default, [1]=appleevent-send, [2]=asr-parser-enter, ...`), removing `mach-kernel-endpoint` & `network-outbound` and **inserting 13 operations** (`asr-parser-enter`, `coalition-info`, `consume-extension`, `file-graft`, `file-ungraft`, `fs-info`, `isp-command-send`, `process-iopolicy*`, `process-iopolicy-get`, `process-iopolicy-set`, `qtn-exec`, `qtn-exec-no-quarantine`, `exception-entitlement`).
   - **Consequence:** Every operation index **`>= 2` is shifted** between iOS 27 userland (`libsandbox.1.dylib`, `secinitd`, `launchd`, `containermanagerd`) and `22H390` `Sandbox.kext`. Precompiled Seatbelt bytecode blobs (e.g., inside `dyld_shared_cache` / system profiles / `containermanagerd` caches) or `sandbox_check` calls passing iOS 27 op IDs will either check the **wrong permission** or fail profile validation (`invalid sandbox profile` / `failed to populate syscall masks` / out-of-range op ID `>= 198`). Furthermore, `24A446` `launchd` calls `_sandbox_checkattr_alloc`/`_sandbox_checkattr_free` and `Sandbox.kext` changed the `profile` block signature parameter (`I16` unsigned in `24A446` vs `i16` signed in `22H390`).
3. **Why Current `22H390` Liter8 Plan Is Insufficient Here:**
   - [KernelSandboxResolver.swift](/Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelSandboxResolver.swift:28-100) in `boot-jit`/`boot-sep` runs `kernel-sandbox-compatibility` (`sandbox-public`), patching only **6 hooks** (`mpc_ops[36]` `file_check_mmap`, `[87]` `mount_check_mount`, `[88]` `mount_check_remount`, `[91]` `mount_check_unmount`, `[120]` `vnode_check_rename`, `[258]` `vnode_check_exec`), and leaving **all other MACF hooks and profile bytecode compilation/validation live**.
   - **Mitigation:** Either (a) add a hybrid `kernel-sandbox-permissive` resolver in `Liter8Core/Resolvers/Kernel/` that short-circuits `Sandbox` evaluation / `__mac_syscall("Sandbox")` / `vnode_check_open` / `proc_check_spawn` / `mach_lookup` / `extension` checks to allow-all during hybrid bring-up, OR (b) keep enforcement via a `mac_syscall` op-table remapper + `libsandbox` interpose (much higher complexity; `(a)` is strongly recommended for initial A12 hybrid bring-up, noting security relaxation trade-offs).

### 2.6 ISA Compatibility (`ARMv8.3-A` T8020 vs `ARMv8.4-A` T8030 `n104ap`)

Scanning every disassembled instruction in `24A446` `dyld`, `launchd`, and `libsystem_kernel.dylib` (`otool -t -v`):
- Mach-O `cputype/cpusubtype` is `0x100000c / 0x80000002` (`ARM64E` ABI v2, identical to `22H390`).
- **Observed extensions in `24A446` boot binaries:** `pacibsp`/`pacia`/`blraa`/`braa`/`retab` (`ARMv8.3` PAuth), `cas`/`casa`/`casal`/`casl` (`ARMv8.1` LSE), `ldapr`/`ldaprb` (`ARMv8.3` LRCPC), and 6 `bti` instructions in `dyld` (`ARMv8.5` BTI, encoded in HINT space — **executes safely as NOP on `T8020`!**).
- **Observed `ARMv8.4`-only instructions (`ldapur`, `stlur`, `fjcvtzs`, `cfinv`, `rmif`, `setf8`, `setf16`, `xaflag`, `axflag`):** **Zero occurrences** in `24A446` `dyld`, `launchd`, and `libsystem_kernel.dylib`.
- **Unverified risk:** Because `iPhone12,1` (`n104ap`) is `T8030` (**ARMv8.4-A**), `n104ap`'s `dyld_shared_cache_arm64e` or `Cryptex1,SystemOS` / Metal / Accelerate frameworks might emit ARMv8.4-only instructions (`ldapur`/`stlur`/`udot`/`sdot`/`fmlal`) if Apple raised the baseline target for `n104ap` caches beyond generic `arm64e` (`ARMv8.3`). Must be scanned across the full `n104ap` `dyld_shared_cache_arm64e` once an `iPhone12,1` IPSW is acquired (`ipsw dsc` / Capstone instruction audit).

---

## 3. Code Signing, AMFI, PPL & TrustCaches

### 3.1 `22H390` PPL + `StaticTrustCache` Architecture vs iOS 27 `n104ap`

- **`22H390` (`T8020`) has NO TXM and NO SPTM:** Security enforcement splits between **PPL (`PMAP_CS`)** inside XNU and **AMFI (`AppleMobileFileIntegrity`)**.
- **`22H390` Existing `Liter8` Coverage (verified via `.build/release/liter8 resolve kernel <plan>` on `kernelcache.release.iphone11.bin`):**
  - **Working plans on `22H390`:** `restore`, `ppl-trust-cache`, `boot-policy`, `aks`, `sep-silence`, `sep`, `credential-manager`, `sandbox-public`, `vm-fault-cs-bypass` (`0xf41edc`), `valeria`, `exception-port`, `mount-suid`, `tfp0`, `boot-public`, `boot-jit` (`137` records per [fixtures/22H390/README.md](/Users/tretrauit/Documents/code/Liter8/fixtures/22H390/README.md)), `boot-tfp0`, `boot-sep`, `boot-sep-tfp0` (`202` records), `diagnostic`.
  - **What those already give iOS 27 userland:**
    - [KernelPPLTrustCacheResolver.swift](/Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelPPLTrustCacheResolver.swift:5-15) (`t8020-loaded-trust-cache-xnu11417-v1`) forces PPL's loaded-trust-cache lookup to succeed (`trust level 8` — platform binary), allowing ad-hoc or non-trustcache iOS 27 Mach-Os (`dyld_shared_cache`, `launchd` after `resign_pagehashes.py`, `lhook`, `BootStrap` binaries) to launch.
    - [KernelAMFIResolver.swift](/Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelAMFIResolver.swift:9-38) stubs `AMFIIsCDHashInTrustCache` (`return 1`), `launch-constraints` (`return 0` — neutralizes all Special Slot `0x8`/`0x9` launch constraints), `PE_i_can_has_debugger`, `developer_mode_state`, post-validation, and `dyld` policy calls.
    - `KernelExceptionPortResolver` clears `thid_should_crash` so crash reporters / `EXCEPTION_DEFAULT` handlers on platform-elevated apps do not kill processes.
    - `KernelPPLRestrictedEntitlementsResolver` relaxes `PMAP_CS` devmode and `task_conversion_eval_internal` hardened gates.

### 3.2 TrustCache v2 Binary Format & `StaticTrustCache` Parity

Decoding all 6 extracted `.trustcache` payloads (`Static`, `CryptexSys`, `CryptexApp`) from `22H390` and `24A446` directly shows **100% format compatibility**:

| File | Raw Size | Version | Entry Count | Entry Size | Distinct `(hashType, flags, constraintCategory)` |
| --- | ---: | ---: | ---: | ---: | --- |
| `22H390 StaticTrustCache` (`094-32673-046`) | 78,504 B | `2` | 3,270 | 24 B | `(2,0,{0..5,10..12,14..16,18})`, `(2,2,2)`, `(1,0,2)`, `(2,1,1)` |
| `22H390 CryptexSys` (`094-33029-046`) | 2,328 B | `2` | 96 | 24 B | `(2,0,{0,1,2,4,5})` |
| `22H390 CryptexApp` (`094-32850-046`) | 744 B | `2` | 30 | 24 B | `(2,0,{1,2})` |
| `24A446 StaticTrustCache` (`043-69462-662`) | 91,416 B | `2` | 3,808 | 24 B | **Exact same subset**: `(2,0,{0..5,10..12,14..16,18})`, `(2,2,2)`, `(2,1,1)` |
| `24A446 CryptexSys` (`043-70113-711`) | 3,144 B | `2` | 130 | 24 B | `(2,0,{0,1,2,4,5})` |
| `24A446 CryptexApp` (`043-69297-793`) | 840 B | `2` | 34 | 24 B | `(2,0,{1,2})` |

No new TrustCache header version (`v2` in both) or constraint category was introduced in `24A446`. Even better: because tethered `iBEC` skips Image4 validation (`IBSSValidateResolver`), `boot_artifacts.py` can also sign iOS 27's own `StaticTrustCache.img4` (`trst`) with `device-ticket.im4m` as a clean baseline alongside `KernelPPLTrustCacheResolver`.

### 3.3 `LC_BUILD_VERSION`, CodeDirectory & PQC Checks

1. **`LC_BUILD_VERSION` (`24A446` binaries):** `dyld`, `launchd`, `asr`, `libSystem.B.dylib`, and `libsystem_kernel.dylib` all carry `platform = 2 (PLATFORM_IOS)`, `minos = 27.0.0`, `sdk = 27.0.0`. (Hypothesis: `22H390` XNU `load_machfile` validates `platform == PLATFORM_IOS` and `cputype`/`cpusubtype`, **not** an upper bound on `minos`; verify `load_machfile` in `KC18` before hardware test.)
2. **CodeDirectory & PQC Code Signing:**
   - Although `24A446` `AMFI` adds `"PQC code signing support compiled in"` and sysctl `pqc_codesigning_enabled` (`22H390=False, 24A446=True`), every inspected `24A446` Mach-O still uses standard `CodeDirectory` `ver=0x20400, flags=0x2 (adhoc), hashType=2 (SHA-256), hashSz=32`.
   - `24A446 launchd` increases `nSpecialSlots` from `7` (`22H390`, slots `0x2, 0x5, 0x7`) to `9`, adding Special Slot `0x9` (`magic=0xfade8181`, 79-byte launch constraint blob). [resign_pagehashes.py](/Users/tretrauit/Documents/code/Liter8/device/launchdhook/resign_pagehashes.py:57-100) preserves all special slots in place and recomputes only code-slot hashes; `launch-constraints` are neutralized by `KernelAMFIResolver`.

### 3.4 **Critical Code-Signing Gap on `22H390`: Missing `kernel-codesign-invalid`**

Verified directly via `.build/release/liter8`:
- `.build/release/liter8 resolve kernel ppl-allow-invalid KC18` -> **`Error: resolver produced no candidate: PPL pmap allow-invalid producer`**
- `.build/release/liter8 resolve kernel vm-map-protect KC18` -> **`Error: resolver produced no candidate: vm_map_protect execute-downgrade gate`**
- Because `ios18_7_12-22H390-d331` omits `kernel-codesign-invalid`, `boot-jit` on `22H390` applies **only** `KernelVMFaultCSBypassResolver` (`0xf41edc`).
- **Consequence ([KernelCodeSigningResolver.swift](/Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelCodeSigningResolver.swift:3-9), [README.md](/Users/tretrauit/Documents/code/Liter8/README.md)):** Running processes (including iOS 27 `SpringBoard`, `WebKit` JIT, `RootHide` / `ElleKit` `TweakLoader.dylib` tweaks) **cannot** rewrite signed executable pages (`MSHookFunction`) without dying with `CODESIGNING / Invalid Page`. Only `__DATA,__interpose` hooks (`lhook.c`) and Objective-C method swizzling survive until `pmap_create_options_internal` (`+0xc2`) and `vm_map_protect` bit-9 signatures are ported for `xnu-11417` `T8020` in `KernelCodeSigningResolver.swift`.

### 3.5 Kernel State & Device-Hook Anchors Tied to `22H390`

- **`KernelValeriaResolver.ownerStateWordOffset`:** Verified as **`0x48`** on `22H390` `xnu-11417` ([KernelValeriaResolver.swift](/Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelValeriaResolver.swift:22-61)). Because the hybrid boots `22H390`'s kernelcache, `0x48` remains valid without change.
- **`lhook.c` + `userland_fixups.py` + `l8reboot.c`:**
  - [userland_fixups.py](/Users/tretrauit/Documents/code/Liter8/device/userland_fixups.py:88-98) places hook dylibs (`l8coreauth.dylib`, `l8fdr.dylib`, `l8pair.dylib`, etc.) under `/usr/lib/` on the System volume so restricted platform binaries can load them without violating AMFI/SSV path rules.
  - [l8reboot.c](/Users/tretrauit/Documents/code/Liter8/device/reboot/l8reboot.c:58-64) detects jailbroken boot via `/PATCHED_ARM64_` in `uname().version` (set by `KernelIdentityResolver` on `22H390` kernelcache) and triggers `reboot3(RB2_USERREBOOT)` after clearing `<jbroot>/.lhook_enabled`. Ensure `lhook` also maintains PID 1 `sysctlbyname` shims (`hw.jetsam_properties_product_type`, `hw.mempath`, `kern.userspacereboot*`) inside its constructor even when `.lhook_enabled` is absent (`SESSION_GUARD`), because PID 1 restarts via `launchd` `exec` during userspace reboot.

---

## 4. Local Binary Inventory & Missing Artifacts

### 4.1 IPSWs Present on Disk (Verified via `find` + `stat` + `unzip -l` / `BuildManifest.plist`)

| Path | Size (Bytes) | Version / Build | Devices / Boards (SoC) | State & Suitability for A12 Hybrid |
| --- | ---: | --- | --- | --- |
| `/Users/tretrauit/Documents/code/firmware-research/22H390/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw` | `8,848,398,345` (`8.2 GiB`) | `18.7.12` (`22H390`) | `iPhone11,2` (`d321ap`), `iPhone11,4` (`d331ap`), `iPhone11,6` (`d331pap`) — `T8020` (`0x8020`) | **Complete.** Supplies all A12 bootchain, `kernelcache.release.iphone11`, SEP, Baseband, and `StaticTrustCache`. |
| `/Users/tretrauit/.vphone/ipsws/iPhone17_3_27.0.1_24A446_Restore-1c2c1e8da8de.ipsw` | `12,343,857,610` (`11.5 GiB`) | `27.0.1` (`24A446`) | `iPhone17,3` (`d47ap`) — `T8140` (`0x8140`) | **Complete.** Used here to measure `xnu-13432.2.10~2` & `24A446` userland/Cryptex/TrustCache binaries. Wrong device class/UI scale/board configs for `d331pap`, though shares core `24A446` `arm64e` ABI. |
| `/Users/tretrauit/.vphone/ipsws/iPhone18_2_27.0.1_24A446_Restore-ab0fffbe8436.ipsw` | `12,708,916,186` (`11.8 GiB`) | `27.0.1` (`24A446`) | `iPhone18,2` (`v54ap`) — `T8150` (`0x8150`) | **Complete.** Newer `T8150` SoC; unsuitable as A12 userland donor (`Display`/scale/board assets). |
| `/Users/tretrauit/.vphone/ipsws/c0ecdb4b310cf5239ab2b248dd3098eec297dc5aa3bbe6ad-b80d96a0b616.ipsw` | `1,199,454,323` (`1.1 GiB`) | `26.4` (`23E5207q`) | `ComputeModule14,1/14,2/17,2`, `Mac14,14`, `iPhone99,11` | **Complete.** Virtual/vphone research image, not iOS 27 iPhone userland. |
| `/Users/tretrauit/Documents/code/firmware-research/24B156/iPhone12,3,iPhone12,5_27.2.1_24B156_Restore.ipsw` | `9,763,618,816` (`~9.1 GiB` growing during inspection) | `27.2.1` (`24B156`, per filename) | `iPhone12,3` (`d421ap`), `iPhone12,5` (`d431ap`) — `T8030` (`0x8030`) | **Incomplete / still downloading** at time of check (`unzip -l` failed: `End-of-central-directory signature not found`). Targets iPhone 11 Pro / Pro Max (OLED, shares `24B156` `launchd` with `n104ap` per `IPSWManifest.swift:876`, different `launchd.plist` cache digest). |

### 4.2 Existing Extracted Research Trees & Repo Fixtures

- **Pre-extracted `22H390` workspace (`/Users/tretrauit/Documents/code/firmware-research/22H390/`):**
  - `fixture-root/offsets/22H390/`: clean `iBSS.d331.RELEASE.bin`, `iBSS.d331p.RELEASE.bin`, `kernelcache.release.iphone11.bin` (`58,114,048` B), `DeviceTree.d331ap.im4p`, `DeviceTree.d331pap.im4p`, `asr`, `coreauthd`, `ctkd`, `mobileactivationd`, `restored_external`, `CommCenter`.
  - `os-dec/094-32673-046.dmg` (`7,736,393,728` B decrypted `22H390` OS DMG) and `ramdisk-payload.dmg` (`168 MiB`).
  - `work/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore/` and `work/context.json` (`d331pap`, schema 3).
- **Liter8 Fixtures (`/Users/tretrauit/Documents/code/Liter8/fixtures/`):**
  - `22H390/{d331ap,d331pap}/`: 27 files per board (`kernel-boot-jit`, `kernel-boot-sep-tfp0`, `kernel-sandbox-public`, `kernel-ppl-trust-cache`, `kernel-tfp0`, `ibss-*`, `ibec-restore`, userland JSONs) + `README.md`.
  - `n104ap` iOS 27 fixtures: `24A435/n104ap/` (21 JSONs), `24A437/n104ap/`, `24A446/n104ap/kernel-tfp0-n104-24A446.json` (`kernelcache.release.iphone12b`, `67,534,848` B), `24A5390f/n104ap/` (20 JSONs), `24B5084k/n104ap/` (20 JSONs).

### 4.3 Still Needed for an A12 (`iPhone11,6`) Hybrid Build

1. **Already on disk:** `iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw` (supplies A12 kernel + bootchain).
2. **Missing from disk (Required Donor):** An **`iPhone12,1` (`n104ap`) iOS 27 IPSW** matching a Liter8-reviewed rootfs profile — specifically **`iPhone12,1_27.0.1_24A446_Restore.ipsw`** or **`iPhone12,1_27.2.1_24B156_Restore.ipsw`** (both `.reviewed` in [IPSWManifest.swift](/Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Firmware/IPSWManifest.swift:477-495,845-863) and closest non-OLED Liquid Retina LCD hardware analog to `iPhone11,6` / `iPhone11,4`, avoiding the iPhone 11 Pro OLED `d421ap`/`d431ap` differences unless `24B156` finishes downloading and is explicitly used as a temporary test donor).

---

## 5. Verified Facts vs Hypotheses & Next Discriminating Checks

### Directly Verified (Observed in Binaries / Source / CLI Output)
- `22H390` `xnu-11417` vs `24A446` `xnu-13432`: exact 9 new BSD syscalls, Mach trap `63` `nargs` change, MIG `4815`/`4822`/`4823`/`4824`/`4826`–`4829` diffs, Seatbelt op count (`198` vs `209`, shifted indices `>= 2`), `mpc_ops` growth (`334` -> `337`, +15 active slots), and exact presence/absence of listed `sysctl` tokens.
- `24A446` `/sbin/launchd` fatally calls `_abort_with_reason(7, 1, ...)` if `hw.jetsam_properties_product_type` is unset or `sysctlbyname("hw.mempath")` fails, and neither OID exists in `22H390` `kernelcache.release.iphone11.bin`.
- `24A446` `dyld` (`libignition`) uses syscall `#549` (`graftdmg`) + `_amfi_load_trust_cache` when `cryptex1` canary exists, and falls back (`ENOENT` -> `8`) when absent; `24A446` `hw.optional.arm.caps` and `security.mac.img4.ignition_blob` gracefully handle `ENOENT`/failure.
- All 6 `22H390`/`24A446` trustcaches use format v2 (`24`-byte entries) with matching constraint categories `{0..18}`; `24A446` RamDisk binaries use `CodeDirectory` `0x20400` SHA-256 (`MINOS 27.0.0`, `ARM64E` `0x100000c/0x80000002`, no PQC signatures, zero `ARMv8.4`-only instructions in `dyld`/`launchd`/`libsystem_kernel.dylib`).
- `22H390` `kernel-boot-jit` (`137` records) lacks `ppl-allow-invalid` and `vm-map-protect` (`liter8 resolve` fails with no candidate).

### Hypotheses Requiring Binary Inspection (once `iPhone12,1` IPSW is on disk) or Device Testing
1. **`n104ap` `dyld_shared_cache_arm64e` ARMv8.4 ISA scan:** Inspect all dylibs inside `n104ap` `Cryptex1,SystemOS` to confirm zero `T8020`-unsupported `ARMv8.4` instructions (`ldapur`/`stlur`/`udot`/`sdot`/`fmlal`) outside `hw.optional` CPU guards.
2. **Decrypted `n104ap` `SystemOS` & `OS.dmg` APFS feature flags & `JetsamProperties`:** Inspect `APSB` `incompatible_features` on `24A446`/`24B156` `n104ap` `SystemOS` & `OS.dmg`, and verify `com.apple.jetsamproperties.N104.plist` compatibility when aliased to `D331p` (or spoofed via `hw.jetsam_properties_product_type`).
3. **Unpacked `/System/Cryptexes/{OS,App}` boot vs `apfs_graft` kernel patch:** Test on `d331pap` hardware (serial console `-v serial=3`) whether `24A` `dyld` + `cryptexd` boot cleanly with unpacked Preboot Cryptexes and absent `cryptex1` canary, or if `launchd`/`cryptexd` stalls waiting on a grafted Cryptex mount.
4. **Deferred memory reclamation & `mach_vm_region_recurse`:** Inspect `KC18` (`0xfffffff007f1d5c8`) `infoCnt` upper-bound check (`19` vs `21`) and test in `n104ap` `libsystem_malloc` whether `-302`/`-303` from `4822`/`4823`/`4828` falls back safely or requires a userland shim.
5. **Hardware subsystems:** `22H390` `AGXG11P` Metal / `IOMobileGraphicsFamily` userland compatibility with iOS 27 `Metal`/`QuartzCore`/`SpringBoard`, `SEPOS` pairing (`--with-sep`), and iOS 27 `Setup`/`MobileActivationD`/`CommCenter`/`SpringBoard` userland patch resolvers against the donor rootfs remain unverified until `iPhone12,1` binaries and a `d331pap` boot are tested.
