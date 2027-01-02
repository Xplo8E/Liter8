# Prior Art Research: Porting Newer iOS Userlands onto Older / Unsupported Apple Silicon (Relevance to iOS 27 on A12 / `iPhone11,6` `22H390`)

**Scope & Evidence Standard:** This document surveys primary-source repositories, source diffs, binary patchers, and technical write-ups on booting newer iOS/macOS userlands on older kernels or unsupported Apple hardware, evaluated specifically against the target problem of porting **iOS 27** onto **iPhone XS Max (`iPhone11,6`, `d331pap`, A12 Bionic / `T8020`, currently running iOS 18.7.12 `22H390` / `xnu-11417.140.69.706.66~1`)**.

Every factual claim below separates:
- **Verified primary-source facts** directly observed in public repositories, commits/PRs, Apple OSS XNU/dyld source diffs, or `Liter8` source/documentation;
- **Hardware / runtime boundary notes** (what was actually booted on hardware vs. host-only/VM/non-Apple hardware);
- **Unverified hypotheses / community gaps** where no primary implementation exists yet.

---

## Executive Summary & Baseline Context in `Liter8`

Apple dropped official support for the **A12 Bionic (`T8020`, `0x8020`)** lineup (iPhone XS, XS Max, XR) after **iOS 18** (`18.7.12` / `22H390`), while **A13 Bionic (`T8030`, `0x8030`)** (iPhone 11 / SE 2) retained official support through **iOS 26 and iOS 27**. Consequently, iOS 27 IPSWs contain **no `T8020` kernelcache, no `AGXFirmwareKextG11P` / `AGXMetalA12` GPU stack, no A12 `iBoot`, and no A12 `sep-firmware`**.

Within `Liter8` (`Xplo8E/liter8`):
- **A13 (`iPhone12,1`, `n104ap`) on iOS 27 (`24A5390f`–`24C5037i`, `xnu-13432.*`, TXM):** Hardware-validated (`README.md`, `CODEBASE_GUIDE.md`) on normal boot, root SSH, Sileo, ElleKit (`MSHookFunction` + ObjC hooks), `tfp0`, and App Store, running SEP-less by default (without hardware SEP, APNs, or iCloud).
- **A12 (`iPhone11,6`, `d331pap`) on iOS 18.7.12 (`22H390`, `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020`, PPL without TXM/SPTM):** Hardware-tested (`README.md`, requiring `--experimental --board d331pap`), including `--with-sep` live hardware SEPOS, `ctkd` + `l8ctkd.dylib` + `l8sepbag.kb`, real `albert.apple.com` activation (`l8act.dylib`, `IC-Info.sisv`), APNs push, iCloud/Octagon/Keychain sync (`l8icloud.dylib`, `l8cdp.dylib`), and opt-in software passcode (`l8localauth.dylib`). Note: `CODEBASE_GUIDE.md` and `Sources/Liter8Core/Firmware/IPSWManifest.swift` still mark the `22H390` `DeviceWorkflowProfile` entries `.experimental` and record that `22H390` `boot-jit` lacks a `kernel-codesign-invalid` relaxation (`MSHookFunction` faults under PPL) and `l8reboot` / `tfp0` runtime on A12 remains unverified.

Because closed-source proprietary A12 drivers (PPL, AGX G11P firmware, DCP/IOMFB, SEP mailbox, ANS2) do not exist in iOS 27 and cannot be linked from standalone kexts on modern monolithic `MH_FILESET` kernelcaches, the only viable architectural path for iOS 27 on A12 is a **hybrid userland-on-older-kernel port**: booting A12's **`22H390` (`xnu-11417`) kernelcache + `sep-firmware.d331.RELEASE.im4p` + `DeviceTree.d331pap.im4p`** beneath a **patched iOS 27 root filesystem, Cryptex OS/App, and `dyld_shared_cache`**.

Prior art proves this hybrid model works across major Darwin jumps when every ABI boundary is systematically bridged, with **four dominant technical bottlenecks** for iOS 27 on A12:
1. **CPU ISA & `dyld`/kernel ABI drift** (`xnu-11417` -> `xnu-13432`: `mach_msg2` `MACH64_POLICY_*` bitfield renumbering, new syscalls/Mach traps, `SHARED_REGION_SIZE_ARM64` 6 GiB ceiling, `containermanagerd` exec upcall removal, built-in platform sandbox profiles, and A12 ARMv8.3-A vs A13 ARMv8.4-A instructions).
2. **Dropped GPU driver (`AGX G11P` / `AGXMetalA12`) & `.metallib`/IOMFB/IOSurface drift** (A12 Apple GPU Family 5 vs iOS 27 `Metal.framework` / `RenderBox` / `Liquid Glass` shaders and `IOMFB::SwapEnd` struct growth).
3. **Cryptex mounting & `launchd`/SSV trust boundaries** (mapping `dyld_shared_cache` from Preboot/Root, APFS root-hash enforcement, and `launchd` metadata slack).
4. **Live `22H390` SEPOS vs iOS 27 userland (`AKS` / `keybagd` / `securityd`)** (`aks_unlock_bag` 4-vs-5 scalar drift, `effaceable-storage` absence, and `ctkd`/`MobileActivation`/`CoreCDP` compatibility).

---

## 1. Hybrid Userland-on-Older-Kernel & Cross-SoC / Cross-Version Porting Prior Art

### 1.1 `Lakr233/vphone-cli` & `wh1te4ever/super-tart-vphone-writeup` (Direct Hybrid Prior Art)

- **Repositories:** [`https://github.com/Lakr233/vphone-cli`](https://github.com/Lakr233/vphone-cli), [`https://github.com/wh1te4ever/super-tart-vphone-writeup`](https://github.com/wh1te4ever/super-tart-vphone-writeup)
- **What it actually does (verified in `Research/` and `VPhoneExecutable/`):**
  Boots genuine Apple iOS/iPadOS/tvOS/watchOS/visionOS userlands inside Apple's `vresearch101` (`Virtualization.framework` / Private Cloud Compute) VM on Apple Silicon Macs, **intentionally mixing kernel and userland versions across major OS jumps**:
  - **Newer userland on older kernel:** Boots **iOS 27.0.1 (`24A446`), iOS 27.1 (`24A94425`), iOS 27.2 (`24B91020`), and iOS 27.3 (`24C69`)** userlands on a **`cloudOS 26.4` (`23E5207q`, `xnu-12377.100.591.502.1`)** kernel (`Research/0_binary_patch_comparison.md`).
  - **Older userland on newer kernel:** Boots **iOS 16.6.1 (`20G81`)**, **iOS 17.7 (`21H16`)**, and **iOS 18.6.2 (`22G100`)** userlands on **`cloudOS 26.1` (`23B85`)** kernels (`Research/Guest/ios16_bringup.md`, `ios17_bringup.md`, `ios18_gpu_transport.md`).
- **Key architectural takeaway (`applyIOS27` vs `applyIOS27LegacyKernel`):**
  In `Research/0_binary_patch_comparison.md` (entry `2026-11-16`), `vphone-cli` explicitly separates patches required by an iOS 27 userland on *any* kernel from shims required **only** when running iOS 27 on an older `26.4` kernel (`applyIOS27LegacyKernel`): `sharedRegionSize`, `containerManagerUpcall`, `diskImages2ClientAbi`, `iomfbSwapEnd`, `sandbox ops[124]`, `BackboardWirelessPerception`, `aks_unlock_bag`, and `apfs_sha3_hash`.
- **Verification scope & boundary:** Hardware-tested on Apple Silicon Macs under `Virtualization.framework` (`AVPBooter`/`OpenAVB` + `AVPSEPBooter`/`OpenSEP`) using paravirtualized VirtIO/PVGraphics devices rather than physical iPhone A12 silicon (`T8020` PPL/AGX G11P).

### 1.2 `UniXNU`, `Droid-VM/macOS-DroidVM`, and `GIT-LINCC/nx789j-hakios-ios26` (Clean-Room Kernel + Stock Newer Userland)

- **Repositories:**
  - [`https://github.com/UniXNU/UniXNU`](https://github.com/UniXNU/UniXNU) (`UniXNU/AdrenoMetal`, `UniXNU/Adreno740`, `UniXNU/DarwinBoot`)
  - [`https://github.com/JohnLeeeeeee678/UniXNU-raphael`](https://github.com/JohnLeeeeeee678/UniXNU-raphael) (iOS 16.7.16 userland on SM8150)
  - [`https://github.com/GIT-LINCC/nx789j-hakios-ios26`](https://github.com/GIT-LINCC/nx789j-hakios-ios26) (iOS 26.6.2 `23G90` userland on SM8750 / Adreno 830)
  - [`https://github.com/Droid-VM/macOS-DroidVM`](https://github.com/Droid-VM/macOS-DroidVM) (macOS 27.0.1 `26A434` / 27.2 userland & KC27 on `xnu-12377.121.6`)
- **What they do (verified in patches and docs):**
  Run unmodified Apple APFS System volumes (e.g., `iPhone18,1_26.6.2_23G90_Restore.ipsw` in `nx789j-hakios-ios26/docs/system_full_t119.md` or macOS 27 userland in `macOS-DroidVM/k27/TODO.md`) on top of a modified open-source **`xnu-12377.121.6`** (`apple-oss-distributions/xnu`) kernel:
  - Backport missing Darwin 26/27 BSD syscalls, KPIs, and shared-region slide guards (`UniXNU/patches/xnu-12377/darwin26-syscalls.patch`, `darwin26-kpi.patch`, `darwin26-shared-region.patch`; `macOS-DroidVM` `bsd/kern/k27_compat.c`).
  - Document exact kernel-to-kext and userland-to-kernel ABI drifts when advancing from XNU 12377 (26.x) to macOS/iOS 27 (`k27/TODO.md`), including `TrustCacheInterface_t` v5 shift, `mpo_vnode_check_lookup_preflight` PAC discriminator change, and `APFS` `FSIOC_KERNEL_ROOTAUTH`.
  - Replace Apple's Metal/AGX stack via `AdrenoMetal` + `metal2vulkan` + Mesa Turnip and migrate `.metallib` archives (`docs/system_full_t119.md`, `patches/gpu2/adrenometal-macho-mtlb-t58.patch`).
- **Verification scope & boundary:** Built for non-Apple Qualcomm ARM64 hardware under UEFI/Gunyah; `nx789j-hakios-ios26` and `macOS-DroidVM` document extensive hardware/VM logs, while `UniXNU` depends on open-source XNU compilation (not directly portable as a binary to Apple A12 without re-implementing every proprietary Apple SoC driver).

### 1.3 OpenCore Legacy Patcher (`dortania`) & Acidanthera (`CryptexFixup`, `RestrictEvents`, `AMFIPass`, `MetallibSupportPkg`)

- **Repositories:**
  - [`https://github.com/dortania/OpenCore-Legacy-Patcher`](https://github.com/dortania/OpenCore-Legacy-Patcher)
  - [`https://github.com/acidanthera/CryptexFixup`](https://github.com/acidanthera/CryptexFixup)
  - [`https://github.com/acidanthera/RestrictEvents`](https://github.com/acidanthera/RestrictEvents)
  - [`https://github.com/dortania/MetallibSupportPkg`](https://github.com/dortania/MetallibSupportPkg)
  - [`https://github.com/kilinccagatay/Safari26-PreAVX-Fix`](https://github.com/kilinccagatay/Safari26-PreAVX-Fix)
  - [`https://github.com/hackdoc/AMFIPASSH`](https://github.com/hackdoc/AMFIPASSH) / `AMFIPass` derivatives (e.g., `kgp-macPro/OCLP-lzhoang2801-amfipassbeta`)
- **Why this matters for iOS 27 on A12:** Although macOS OCLP boots a *newer* XNU kernel (unlike hybrid older-kernel iOS), its **userspace, Cryptex, Metal, and CPU-ISA compatibility layers** are the most battle-tested Darwin prior art for keeping dropped Apple hardware alive across major Apple OS jumps (through macOS 15 Sequoia and 26/27 Tahoe):
  - **`CryptexFixup`:** Swaps Cryptex selection at install/update (`cryptex-system-x86_64` -> `cryptex-system-arm64e` to retain a pre-AVX2 `dyld_shared_cache`) and patches `apfs.kext`'s `_authenticate_root_hash` to bypass APFS root-hash rejection.
  - **`MetallibSupportPkg` + `metal_3802.py` + `tahoe_graphics.py`:** Transplants legacy Metal/MTLCompiler bundles alongside compatibility shims (`libMTL3802DriverCompat.dylib`) and decompiles/patches/recompiles system `.metallib` shaders via `metal-objdump` / `xcrun metal`.
  - **`RestrictEvents` + `Safari26-PreAVX-Fix`:** Uses kernel `sysctl` spoofing (`revpatch=f16c`, `revpatch=jsc`) and targeted userspace instruction rewriting (replacing 32 AVX `vmovaps` instructions in JSC's `ctiMasmProbeTrampoline` with SSE `movaps`) to prevent `SIGILL` on older CPUs.

### 1.4 Tethered Exploit, Dual-Boot, and Downgrade Toolchains

| Project | Repo / URL | Mechanism & Scope | Relevance / Limits for iOS 27 -> A12 |
| --- | --- | --- | --- |
| **`usbliter8`** | [`JoshAtticus/usbliter8`](https://github.com/JoshAtticus/usbliter8) | A12/A13 USB SecureROM exploit via RP2350 microcontroller | Enables pwned DFU + arbitrary unsigned iBSS/iBEC/kernel/DT loading on `T8020` (`iPhone11,6`). |
| **`Liter8`** | [`Xplo8E/Liter8`](https://github.com/Xplo8E/Liter8) | Semantic Swift patcher + Python workflow for A13 iOS 27 & A12 `22H390` | Provides proven semantic resolvers, `lhook` PID 1 injection, `--with-sep` (`l8ctkd`/`l8act`/`l8icloud`/`l8cdp`) & SEP-less (`l8keychain`/`l8localauth`) frameworks. |
| **`doublera1n`** | [`34306/doublera1n`](https://github.com/34306/doublera1n) | `usbliter8`-based 2nd-Data (`DataB`) & developing `os2` dual-boot on A13 iOS 27 | `dualboot.py` + `device/os2-stage.sh` show APFS role separation (`OS2System` role 8 VM, `OS2Data` role 512 Enterprise) & `Preboot:/Cryptexes/ob/os2/<build>` symlinking for 2nd iOS (`os2` is explicitly **not device-tested yet**). |
| **`palera1n`** | [`palera1n/palera1n`](https://github.com/palera1n/palera1n) | `checkm8` (A8–A11) tethered jailbreak; `fakefs`/`bindfs` vs rootless | Demonstrated SSV workarounds (`fakefs`/`bindfs`) and A11 SEP passcode conflicts on checkm8 boots; boots matched kernels, not cross-version hybrid userlands. |
| **`dualra1n` / `downr1n` / `sunst0rm`** | [`dualra1n/dualra1n`](https://github.com/dualra1n/dualra1n), `mineek/sunst0rm`, `edwin170/downr1n` | `checkm8` (A7–A11) tethered dual-boot / downgrade (iOS 13–15) | Use `gaster`/`iBoot64Patcher`/`Kernel64Patcher`/`dtree_patcher`; assume compatible SEP already on device. |
| **`seprmvr64` / `Semaphorin` / `seposfun`** | [`mineek/seprmvr64`](https://github.com/mineek/seprmvr64), [`LukeZGD/Semaphorin`](https://github.com/LukeZGD/Semaphorin), [`justtryingthingsout/seposfun`](https://github.com/justtryingthingsout/seposfun) | Kernel-patches iOS 7–14 kernels to ignore incompatible newer SEP (`seprmvr64.c`) | Disables `AppleSEPManager` panics, `AppleKeyStore` operations, `AppleBiometricSensor`, and forces NULL passcode; breaks Touch/Face ID, passcodes, and protected Wi-Fi. |
| **`turdus merula`** | [`https://sep.lol/`](https://sep.lol/), [`turdus-m3rula/turdusra1n_lib`](https://github.com/turdus-m3rula/turdusra1n_lib) | `checkm8` + **`blackbird`** SEPROM exploit (A9–A10X only) | Can boot arbitrary/downgraded SEP with working Touch ID/passcode on A9–A10X; **inapplicable to A12** (no public A12 SEPROM exploit). |
| **`SundanceInH2A`** | [`NyanSatan/SundanceInH2A`](https://github.com/NyanSatan/SundanceInH2A), [`nyansatan.github.io/run-unsupported-ios`](https://nyansatan.github.io/run-unsupported-ios/) | Ported iOS 6.0 onto unsupported iPod touch 3 (`S5L8922X`) | Relied on leaked internal iOS 6 standalone kexts for `S5L8922X` + `kcgen` + DeviceTree diffing + `MobileGestalt` & DSC patching; modern iOS has no standalone kexts. |

### 1.5 Community Status on iOS 17/18/26/27 Backports (Verified vs. Unverified)

A targeted search across GitHub (`gh search repos` for `"iOS 17" "iPhone X"`, `"iOS 18" "iPhone X"`, `"iPadOS 18" "A10X"`, `"iOS 26" "A12"`, `"iOS 27" "A12"`) and web write-ups found:
- **No verified, working open-source port** of iOS 17/18 to A11 (`iPhone X`) or iOS 26/27 to A12 (`iPhone XS`/`XR`).
- Repositories matching `"iOS 27"` + `"A12"` (`Mac-XK/ios27-jb-kit`, `Leeksov/usbliter8-iboot-patchfinder`, `yova2flash/ramdisk-a12-a13-until-ios-27`, `AthenDrakomin-hub/ios-activation-protocol-notes`) cover **`usbliter8` BootROM/iBoot/ramdisk tooling** or **activation protocol research** (with `ios-activation-protocol-notes` explicitly debunking two false "A12+ bypass" claims after source inspection).
- Community forum claims about "simply changing `BuildManifest` or spoofing `ProductType` to install iOS 17/18 on A11 or iOS 26/27 on A12" are **technically invalid**: IPSWs lack A12 kernel/AGX/SEPOS binaries entirely, and `SpringBoard`/UI frameworks cannot boot without resolving the ABI/driver layers below.

---

## 2. XNU Syscall, Mach-Trap, Sysctl & IOKit Compatibility Across Major iOS Jumps

To evaluate running **iOS 27 (`dyld` + `libSystem` + frameworks)** on **A12's `22H390` kernel (`xnu-11417.140.69`)**, we diffed Apple's open-source `xnu-11417.140.69` (iOS 18.7.12 era) against `xnu-12377.121.6` (iOS 26.5 era) in `apple-oss-distributions/xnu`, and cross-referenced `UniXNU`, `macOS-DroidVM` (`k27`), `vphone-cli`, and `dyld-1378`.

### 2.1 BSD Syscall & Mach Trap Table Drift

Direct `diff -u` of `apple-oss-distributions/xnu` between `xnu-11417.140.69` and `xnu-12377.121.6`:
- **`bsd/kern/syscalls.master`:** Slot `164` changed from `nosys` to `funmount(int fd, int flags)`.
- **`osfmk/kern/syscall_sw.c`:** Mach trap `63` changed from `kern_invalid` to `mach_vm_reclaim_update_kernel_accounting_trap` (`3` args, `5` words, `munge_wll`).
- **Additional Darwin 26/27 syscalls revealed by `UniXNU/patches/xnu-12377/darwin26-syscalls.patch`:** When running stock iOS 26.6.2 (`23G90`) userland on `xnu-12377`, `UniXNU` had to implement or shim previously `nosys` slots in `syscalls.master`:
  - `148`: `pipe2(fildes, flags)` (`O_CLOEXEC | O_CLOFORK | O_NONBLOCK`)
  - `149`: `sys_dup3(from, to, flags)` (`O_CLOEXEC | O_CLOFORK`)
  - `214`: `fchflagsat(fd, path, flags, flag)`
  - `215`: `getumask(void)`
  - `246`, `247`: `aio_readv`, `aio_writev` — **notably shimmed to return `ENOTSUP` instead of `nosys`'s fatal `SIGSYS`**, allowing callers to fall back cleanly!
  - `249`: `fsctlat(fd, path, cmd, data, options)`
  - `352`: `guarded_ftruncate_np(fd, guard, length)`

**Binary-kernel shimming techniques (when XNU source cannot be recompiled for A12):**
1. **In-kernel `sysent[]` / `mach_trap_table[]` cave patching:** In XNU `syscalls.master`, unimplemented slots point to `nosys` (which raises `SIGSYS` in BSD!). Overwriting unused `sysent[]` or `mach_trap_table[]` entries in `__DATA_CONST` (or `__DATA`) to jump into an executable `__TEXT_EXEC` cave allows returning `-ENOTSUP`/`-ENOSYS` safely without `SIGSYS`, or implementing lightweight wrappers (e.g., `pipe2` -> `pipe` + `fcntl`, `dup3` -> `dup2` + `fcntl`, `getumask` -> read `p->p_fd.fd_cmask`). *Caveat on A12 `T8020`:* `sysent[]`/`mach_trap_table[]` sit in read-only PPL/KTRR-protected or `__DATA_CONST` memory; iBoot/kernel patches before lockdown (like `Liter8` kernel plans) or modifying `syscall_sw` in the raw kernelcache image before boot avoid runtime PPL restrictions.
2. **Userspace `libsystem_kernel.dylib` / `dyld` patching & `__DATA,__interpose`:** Replace C-level syscall wrappers inside `libsystem_kernel.dylib` (in `dyld_shared_cache` with Page-Hash/CodeDirectory re-attestation) or interpose via `DYLD_INSERT_LIBRARIES`. Note: raw `svc #0x80` calls inside `/usr/lib/dyld` itself run **before** `libSystem` or `DYLD_INSERT_LIBRARIES` loads, so `dyld`-critical syscalls must either work in the kernel or be patched directly inside `/usr/lib/dyld`.

### 2.2 `mach_msg2` Option Bitfield Shift & Mach Port RPC Drift (Critical Blocker)

1. **Direct diff of `osfmk/mach/message.h` (`xnu-11417.140.69` vs `xnu-12377.121.6`):**
   The 64-bit `MACH64_POLICY_*` option bits passed in `x1` to `mach_msg2_trap()` **shifted position completely** between iOS 18.7 (`11417`) and iOS 26 (`12377`):
   - In **`xnu-11417.140.69`**:
     - `MACH64_POLICY_KERNEL_EXTENSION = 0x0002000000000000ull`
     - `MACH64_POLICY_FILTER_NON_FATAL = 0x0004000000000000ull`
     - `MACH64_POLICY_FILTER_MSG       = 0x0008000000000000ull`
     - `MACH64_POLICY_DEFAULT          = 0x0010000000000000ull`
     - `MACH64_POLICY_SIMULATED        = 0x0020000000000000ull`
     - `MACH64_POLICY_TRANSLATED       = 0x0040000000000000ull`
     - `MACH64_POLICY_HARDENED         = 0x0080000000000000ull`
     - `MACH64_POLICY_RIGID            = 0x0100000000000000ull`
     - `MACH64_POLICY_PLATFORM         = 0x0200000000000000ull`
   - In **`xnu-12377.121.6`**:
     - `MACH64_POLICY_KERNEL_EXTENSION = 0x0000002000000000ull`
     - `MACH64_POLICY_FILTER_NON_FATAL = 0x0000004000000000ull`
     - `MACH64_POLICY_FILTER_MSG       = 0x0000008000000000ull`
     - `MACH64_POLICY_DEFAULT          = 0x0000010000000000ull`
     - `MACH64_POLICY_ENHANCED         = 0x0000020000000000ull`
     - `MACH64_POLICY_PLATFORM         = 0x0000040000000000ull`
     - `MACH64_POLICY_CONTAINED        = 0x0000080000000000ull`
     - `MACH64_POLICY_KERNEL           = 0x0000100000000000ull`
     - `MACH64_POLICY_ENHANCED_V0..V3` occupy `0x0001..0x0004 << 48`.
   - **Consequence for iOS 27 on `xnu-11417`:** Every Mach RPC (`libxpc`, `dyld`, `launchd`, MIG) invokes `mach_msg2_trap` with `MACH64_POLICY_*` bits set. Passing Darwin 26/27 policy bits directly into `xnu-11417`'s `mach_msg2_trap` will fail option validation (`MACH_SEND_INVALID_OPTIONS`) or misclassify IPC space policies on the very first Mach IPC in PID 1. A kernel cave hook at `mach_msg2_trap` entry (remapping `options` bits `[51:37]` to `11417` layout) or a `libsystem_kernel`/`dyld` rewrite is therefore mandatory.
2. **`mach_ports_register` / `mach_ports_lookup` (`vphone-cli` `VPhoneMachPortsCompat.c` & `ios16_bringup.md`):**
   Even in reverse direction (iOS 16 userland on `xnu-12377`), `launchd` died with `"could not set up inheritance port"` because old out-of-line port arrays changed to inline-3-port MIG RPCs (`mach_ports_register3`/`lookup3`). Because `libxpc` initializes **before** dyld constructors run, `__DATA,__interpose` alone was insufficient and required a bounded shared-cache patch in `libxpc`.

### 2.3 `ulock` & `pthread` / `bsdthread` Compatibility

- Direct diff of `bsd/kern/sys_ulock.c` (`xnu-11417.140.69` vs `xnu-12377.121.6`): Added `vm_map_strip_addr(current_map(), uaddr)` in `uaddr_findobj()` for `HAS_MTE || HAS_MTE_EMULATION_SHIMS` (TBI/MTE pointer tag stripping). Standard `arm64e` PAC pointer stripping already exists on `T8020` `11417`, though any new `UL_OP_*` operation flags introduced between XNU `11417` and `13432` (iOS 27) must be audited against `xnu-11417`'s `sys_ulock.c` switch table so `libdispatch`/`os_unfair_lock` does not hit `EINVAL`.

### 2.4 `sysctl`, `commpage`, and CPU ISA Feature Gating (`A12` ARMv8.3-A vs `A13` ARMv8.4-A)

- **`dyld` Function Variants (`apple-oss-distributions/dyld-1378`):** `dyld/DyldProcessConfig.cpp:2851` queries `sysctlbyname("hw.optional.arm.caps", &hw_opt_arm_caps, ...)` to pick `FUNCTION_VARIANT_ARM64` implementations, and `DyldDelegates.cpp` queries `kern.dyld_flags` and `security.mac.lockdown_mode_state`.
- **`sysctl` & `commpage` CPU capability reporting:**
  - `xnu-11417 -> xnu-12377` added new sysctls in `bsd/kern/kern_sysctl.c` (`kern.grade_override`, `kern.thread_block_hint`, `vm.page_swapped_count`, `kern.sptm_*`). Missing non-critical sysctls normally return `ENOENT`, unless a caller asserts (`abort()`/`os_assert`) on failure, in which case `sysctl_register_oid` or a `sysctl` hook can synthesize them (`RestrictEvents` pattern).
  - **A12 (`T8020`, ARMv8.3-A) vs A13 (`T8030`, ARMv8.4-A) ISA gap:**
    - A12 supports `ARMv8.3-A` (`FEAT_PAuth`/PAC, `FP16`, `RDM`). A13 is the minimum official iOS 27 SoC and adds **`ARMv8.4-A` extensions (`FEAT_JSCVT` / `FJCVTZS`, `FEAT_DotProd` / `SDOT`/`UDOT`, `FEAT_FlagM`, `FEAT_LRCPC2` / `LDAPR`, `FEAT_FHM`)**.
    - Because `22H390`'s own kernel `commpage_init_cpu_capabilities()` (`commpage.c`) and `hw.optional.arm.caps` already reflect the **real A12 silicon**, *runtime-dispatched* code (WebKit JSC, dyld Function Variants, Accelerate) should natively select ARMv8.3 paths.
    - **The danger is hard-coded compiler emissions:** If iOS 27 userland slices built for `iPhone12,1` (`n104ap`) unconditionally emit ARMv8.4 instructions (`FJCVTZS`, `UDOT`, `LDAPR`, `CFINV`) without gating on `hw.optional.*`, A12 will trap with `EXC_BAD_INSTRUCTION` (`SIGILL`).
    - **Proven mitigations from prior art:**
      1. *In-kernel undefined-instruction trap emulation:* `vphone-cli`'s `KernelCustomFirmwarePatchCSSC.swift` hooks XNU's undefined-instruction handler (`"Undefined kernel instruction: pc=%p instr=%x"`), uses `COPYIN` + PAC-safe `arm_saved_state64` signing (`pacga`) to emulate unsupported `EL0` `CSSC` instructions in kernel space and advance PC cleanly.
      2. *On-demand `EXC_BAD_INSTRUCTION` Mach exception trap-and-rewrite + static lowering:* `vphone-cli`'s `VPhoneX1Exception.c` + `VPhoneX1Lowering.c` installs a PID 1 Mach exception handler (requiring `set_exception_behavior_allowed` bypass in `0_binary_patch_comparison.md`) that suspends the target task, COW-remaps the faulting page, rewrites unsupported `arm64e.x1` instructions (`PACIBSPPC`/`ADDPT`) to baseline equivalents, restores RX, and retries PC — paired with static whole-DSC lowering (`dyld-cfw-arm64e_x1_cache`, rewriting 24.6M instructions + re-attesting CodeDirectories) so `launchd` doesn't burn CPU on demand.
      3. *Static targeted instruction replacement:* `kilinccagatay/Safari26-PreAVX-Fix` patches unconditional `vmovaps` in `ctiMasmProbeTrampoline` to legacy `movaps`.
    - *Note on `BTI` & `arm64e.x1`:* `BTI` landing pads (`0xd503245f`, seen in iOS 27 `n104ap` kernels and caches) sit in the ARM64 `HINT` space and execute as `NOP` on A12 and A13; `arm64e.x1` (`cpu_subtype 12`) is used by newer A19+/iPhone 19 (`iPhone19,x`), whereas `iPhone12,1` (`n104ap`) iOS 27 IPSWs still ship plain `arm64e` (`cpu_subtype 2`), though `vphone-cli` (`ml_grade_binary` / `exec_mach_imgact`) demonstrates how to admit subtype 12 if ever needed.

### 2.5 IOKit UserClient & KPI ABI Drift Across Major Jumps

Prior art proves IOKit `IOUserClient::externalMethod` (`IOExternalMethodDispatch`) and `IOService` vtables drift in **every** major iOS jump and silently fail with `kIOReturnBadArgument` (`0xe00002c2`) or kernel panics:

| Component / UserClient | Observed ABI Drift | Prior-Art Fix & Source |
| --- | --- | --- |
| **`IOMobileFramebufferUserClient::SwapEnd` (sel 5)** | Struct size grew `0x46C` (iOS 16) -> `0x508` (17) -> `0x560`/`0x588` (26.x) -> `0x6E0` (27.0) -> `0x830` (27.3, token/layer fields shifted `+0x40`) | `vphone-cli` `KernelCustomFirmwarePatchIomfbSwap.swift` (set `__DATA_CONST` `IOExternalMethodDispatch.checkStructureInputSize` to `0xFFFFFFFF` + patch `swap_submit` `cmp w2`) or `DyldSharedCacheIOMFBSwapEndPatcher.swift` (rewrite size/offsets in `_kern_SwapEnd`) |
| **`IOSurfaceRoot`** | Capability reply grew `0x18 -> 0x28`; alloc/lookup reply `0xA68 -> 0xC68` (iOS 16 -> 26) | `vphone-cli` `Research/Guest/ios16_bringup.md` (process-private COW page detour on framework-private IOKit stub) |
| **`AppleDiskImages2` (`DIDeviceCreator/IOUserClient`)** | Client ABI v9 (26.4 kernel) vs v11 (iOS 27 userland) + `RegisterNotificationPort` off-by-one | `vphone-cli` `KernelCustomFirmwarePatchDiskImages2.swift` (NOP `cmp wN,#9; b.ne` + atomic array/bounds widen to `0x800`) |
| **`AppleSEPKeyStore` (`aks_unlock_bag`)** | `scalarInputCount` grew from `3`/`4` (<=26.5) to `5` (26.6+/27) | `vphone-cli` `KernelCustomFirmwarePatchAksUnlockBag.swift` (cave accepts count `4` or `5` and routes to count-4 path) |
| **`IOGPU`** | `_IOConnectCall*` selector scalar/struct counts shifted across iOS 18 -> 26 | `vphone-cli` `Research/Guest/ios18_gpu_transport.md` (symbol-pair `_IOConnectCall*` disassembly + transport wrapper) |
| **MACF / Sandbox / AMFI structs (`26.5 -> 27`)** | `TrustCacheInterface_t` v5 grew +8 bytes (pushing `OSEntitlements` offsets, causing PAC failure); `mpo_vnode_check_lookup_preflight` added `int flags` arg (PAC discriminator `0x421a -> 0x3ad2`) | `Droid-VM/macOS-DroidVM` `k27/TODO.md` (`amfi.h` + `mac_policy_ops` typedef fixes) |

---

## 3. Dyld Shared Cache, Cryptex, `launchd`, `xpcproxy`, & AGX/Metal Compatibility

### 3.1 `dyld_shared_cache` Mapping & `SHARED_REGION_SIZE_ARM64` Ceiling

- **The 6 GiB limit trap:** In `vphone-cli/Research/KernelCustomFirmwarePatches/patch_shared_region_size.md`, the `26.4` (`xnu-12377`) kernel baked `SHARED_REGION_BASE_ARM64 == SHARED_REGION_SIZE_ARM64 == 0x180000000` (6 GiB) into `vm_shared_region_create`, while the iOS 27.0.1 `dyld_shared_cache` spanned `0x185804000` bytes — causing `_shared_region_map_and_slide` to fail with `ENOMEM` so `dyld` couldn't map `libSystem.B.dylib` and `launchd` panicked immediately.
- **Two verified kernel fixes:**
  1. `UniXNU/patches/xnu-12377/darwin26-shared-region.patch` clamps `max_slide` in `vm_unix.c` so `highest + slide <= SHARED_REGION_BASE_ARM64 + SHARED_REGION_SIZE_ARM64` (reclaiming up to 512 MiB of slide headroom).
  2. `vphone-cli`'s `KernelCustomFirmwarePatchSharedRegionSize.swift` grows `SHARED_REGION_SIZE_ARM64` in `vm_shared_region_create` (to `0x1C0000000` = 7 GiB on 26.4, staying under task-map ceilings; native iOS 27 kernels expanded it to `0x380000000` = 14 GiB).
- **Direct implication for A12 (`22H390`, `xnu-11417`):** We must measure the exact virtual span of the target iOS 27 `n104ap` `dyld_shared_cache` against `xnu-11417`'s `SHARED_REGION_SIZE_ARM64` and `max_slide` (`vm_shared_region_create` / `shared_region_map_and_slide_2_np`); if the iOS 27 cache exceeds `22H390`'s shared-region size, patching `vm_shared_region_create` (and clamping `max_slide`) is a **boot-zero prerequisite**.
- **Shared-cache patching & re-attestation:** Whenever a compatibility patch modifies code inside `dyld_shared_cache` (`IOMFB`, `libxpc`, `libsystem_kernel`, `.metallib` / frameworks), `vphone-cli` (`DyldSharedCacheCodeSignature`) and `NyanSatan/SundanceInH2A` prove you must recompute the SHA-256 page hashes in the chunk's embedded `CodeDirectory` (or bypass code signing, though AMFI/PPL on A12 checks cache CodeDirectory hashes unless patched).

### 3.2 Cryptex OS / App Mounting & APFS Volume Seals

- On iOS 16–27, `dyld_shared_cache` lives in the OS Cryptex (`Cryptex1,OS`), normally mounted/grafted at `/System/Cryptexes/OS` with `Cryptex1,SystemTrustCache` (`scrt`) and `Cryptex1,AppTrustCache` (`acrt`).
- **Hybrid mounting prior art (`34306/doublera1n`):** Because XNU only permits mapping a `dyld_shared_cache` from the root volume or `Preboot`, `34306/doublera1n` (`device/os2-stage.sh`, `lib/mk_osb.py`) places the extracted OS/App cryptexes under `Preboot:/Cryptexes/ob/os2/<build>/{OS,App}`, symlinks `/System/Cryptexes/{OS,App}` and `/System/Library/Caches/com.apple.dyld` to that Preboot directory, and uploads `StaticTrustCache` + `Cryptex1,{System,App}TrustCache` via the boot chain.
- **Unsealed / modified rootfs authentication:**
  - `Liter8` patches `KernelRestoreResolver` (`authenticate_root_hash` / `apfs_mount` / `apfs_graft` / SSV checks) so modified system volumes or preboot-grafted trees mount without a sealed Apple snapshot.
  - Note from `vphone-cli` (`0_binary_patch_comparison.md`) and `Droid-VM/macOS-DroidVM` (`k27/TODO.md`): iOS 27 renamed APFS's `authenticate_root_hash` to `validate_root_hash`, changed `apfs_sealvolume` on newer hardware to `sha3_256_4k` (`0x106`), and tightened `FSIOC_KERNEL_ROOTAUTH`. On a hybrid `22H390` kernel (`xnu-11417`), the **22H390 kernel's APFS kext** handles mounting (expecting `SHA-256` APFS volumes and `22H390`'s own `apfs` binary semantics), meaning the restored/staged iOS 27 rootfs must either remain unsealed (with `22H390`'s existing `kernel restore` / SSV patches) or be sealed with `SHA-256` rather than `sha3_256_4k`.

### 3.3 `launchd`, `xpcproxy`, & Platform Sandbox Profile Drift

1. **Removed `containermanagerd` exec upcall (`KernelCustomFirmwarePatchContainerUpcall.swift`):**
   - Older kernels (`26.4`, and potentially `22H390` `xnu-11417` — **must be checked on `22H390`**) perform a synchronous MIG upcall from `_hook_cred_label_update_execve` to `containermanagerd` over `HOST_CONTAINERD_PORT`.
   - iOS 27 **deleted** that kernel upcall and removed the reply server from `containermanagerd`. On an older kernel running an iOS 27 userland, the upcall fails (`MACH_SEND_INVALID_DEST`), causing `Sandbox.kext` to autobox every platform app into `temporary-sandbox` (breaking `SpringBoard`, `backboardd` display lookups, and wallpaper).
   - *Fix:* Force `cbz w0, <success>` -> `b <success>` in `_hook_cred_label_update_execve`. (Re-registering the host special port deadlocks the kernel waiting on a reply iOS 27 cannot send.)
2. **Stale built-in `Sandbox.kext` platform profiles (`BackboardWirelessPerception.h`):**
   - An `xnu-11417` kernel embeds iOS 18.7.12's compiled platform sandbox profiles inside `Sandbox.kext`. Any **new XPC service** added in iOS 27 (e.g., `com.apple.wirelessperception.session` queried synchronously via `dispatch_group_wait` by `backboardd` in iOS 27.3!) will be **denied (`mach-lookup` deny)**, wedging `backboardd` before `CARenderServer` checks in.
   - *Fix:* Either selective `launchd` sandbox hook (`vpSandboxCheckByAuditToken` scoped by `proc_pidpath` + `csops_audittoken` `CS_OPS_IDENTITY`, as in `vphone-cli`'s `BackboardWirelessPerception.h` and `InstallCoordinationPersona.h`), or `Liter8`'s `KernelSandboxCompatibilityResolver` (which must be audited to verify whether it opens `mach-lookup` / `iokit-open-user-client` broadly enough for iOS 27 platform daemons).
3. **`launchd` weak-load & `xpcproxy`:**
   - `Liter8`'s `patch_launchd_cache.py` + `lhook.c` (`--reclaim-metadata` on `22H390`'s 16-byte load-command slack) already handles PID 1 weak-loading without injecting tweaks into `launchd`/`xpcproxy`/hard-denylisted daemons (`amfid`, `trustd`, `securityd`, `keybagd`, `dropbear`).
   - Note that `Liter8`'s `22H390` `boot-jit` plan keeps PPL code-page enforcement active (`kernel-codesign-invalid` is absent on `11417`), so userland shims loaded into iOS 27 processes on `22H390` should prefer **`__DATA,__interpose`** and **ObjC swizzling** (which `l8keychain`, `l8ctkd`, `l8icloud`, `l8cdp`, `l8act` all use) rather than `MSHookFunction` runtime text patching unless a PPL bypass is added.

### 3.4 Dropped GPU Drivers (`A12 AGX G11P`) & Metal / `.metallib` / `CoreAnimation` Compatibility

This is the **hardest technical barrier** for an iOS 27-on-A12 port:
- **Hardware / driver split:** A12 (`T8020`) uses the **AGX G11P** GPU (Apple GPU Family 5: kernel `AGXFirmwareKextG11P`, `AGXAcceleratorG11P`; userland `AGXMetalA12.bundle`). A13 (`T8030`) uses **AGX G12P** (Apple GPU Family 6). As documented by `AsahiLinux/docs` (`docs/hw/soc/agx.md`, `docs/sw/agx-driver-notes.md`), AGX relies on proprietary ASC RTKit firmware (`AGX` firmware loaded by iBoot), shared-memory micro-sequences, and 40-bit UAT page tables that are **tightly coupled per GPU generation**.
- **Why hybrid `22H390` kernel helps — and where it still breaks:**
  Booting A12's `22H390` kernelcache **retains the signed kernel-side `AGXFirmwareKextG11P`, `AGXAcceleratorG11P`, `IOSurface`, and `IOMobileFramebuffer` drivers**, avoiding clean-room AGX firmware RE. However, **four userland incompatibilities** remain, all observed in prior art:
  1. **Missing `AGXMetalA12.bundle` & `IOGPU`/`IOAccelerator` SPI drift:**
     - Transplanting `AGXMetalA12.bundle` (plus `AGXGPURawCounter` / `MTLCompiler` slices) from `22H390` into iOS 27 will hit missing/changed ObjC selectors, reflection classes, and `IOGPU` `IOConnectCall*` struct layouts expected by iOS 27's `Metal.framework`.
     - *Prior art:*
       - **`OCLP` (`metal_3802.py`, `amd_legacy_gcn.py`):** Transplants legacy GPU bundles (`AMDMTLBronzeDriver.bundle`, `AMDShared.bundle`) alongside legacy `MTLCompiler.framework/Versions/3802` + `GPUCompiler.framework/Versions/3802` AND injects a **driver compatibility shim (`libMTL3802DriverCompat.dylib`)** that translates newer Metal pipeline/reflection structs to the older driver ABI.
       - **`vphone-cli` (`ios18_gpu_transport.md`):** Running an `18.6` Metal driver bundle against a `26.1` kernel hit `0xe00002c2` (`kIOReturnBadArgument`) on `IOConnectCall*` size/scalar mismatches and aborted in `MapKit` on `shaderVersionMajor >= 2`. Solved by matching `IOConnectCall*` struct/scalar counts in a `DYLD_INSERT` / transport shim.
       - **`UniXNU/AdrenoMetal` + `nx789j-hakios-ios26` (`RedwoodMetalPlugin.mm`):** Demonstrates writing/adapting an `IOGPU`/`MTLDevice` plugin implementing iOS 26's `Metal.framework` SPIs (such as `MTLRenderPipelineReflection` subclasses in `g15-v33-mtl-reflection-subclasses.patch`).
  2. **`.metallib` / AIR bitcode & Metal 3/4 feature drift (`Liquid Glass`, `RenderBox`, `QuartzCore`, `CoreUI`):**
     - iOS 26/27 frameworks (notably `RenderBox`, `QuartzCore`, `CoreUI`, `VFX`, `VectorKit`) ship precompiled `.metallib` archives targeting newer AIR bitcode / Apple GPU Family 6+ features (e.g., iOS 26/27 Liquid Glass shaders).
     - *Prior art:*
       - **`dortania/MetallibSupportPkg` (`metal_libraries/metallib/patch.py`) + `OCLP` (`tahoe_graphics.py`):** Thin fat `.metallib` Mach-O files, extract `.air` bitcode modules, disassemble via `xcrun metal-objdump --disassemble` to LLVM IR (`.ll`), patch incompatible intrinsics/version tags, recompile to `.air`, and repack via `xcrun metallib`. (`tahoe_graphics.py` also swaps `RenderBox.framework/.../default.metallib` directly with a compatible archive!)
       - **`nx789j-hakios-ios26` (`docs/system_full_t119.md`, `adrenometal-macho-mtlb-t58.patch`):** Explicitly migrated/patched **122 `.metallib` files** across the iOS 26.6.2 rootfs so system UI (SpringBoard, Settings Liquid Glass, Sileo) could compile pipelines.
  3. **`CoreAnimation` compression & daemon prewarm crashes (`ios17_bringup.md`, `ios18_gpu_transport.md`, `tahoe_graphics.py`):**
     - On mismatched GPUs, `CoreAnimation` (`CAEnableIOSurfaceCompression`, `CAEnableFramebufferCompression`, `CAEnableDeepFramebuffer`), `cameracaptured` prewarm (`NRFProcessorV3`), `iconservicesagent` (which writes transparent icons into `IconsCache` if Metal fails silently!), `AegirPoster`, and WebKit GPU-process Canvas rendering (`WebKitExperimentalUseGPUProcessForCanvasRenderingEnabled`) crash or produce black screens unless selectively patched or disabled.
  4. **Software / Non-Metal fallback is NOT viable for full iOS 27 UI:**
     - While `OCLP`'s `NonMetal` patchset (`non_metal.py`, `non_metal_ioaccel.py`) replaces macOS `SkyLight`/`QuartzCore` to restore non-accelerated rendering, both `vphone-cli` (`ios16_bringup.md`, `ios17_bringup.md`) and `DroidVM` (`docs/xnu-12377-port.md`) confirm that modern iOS `SpringBoard`/`backboardd`/`PosterBoard`/Liquid Glass **hard-require a working Metal/IOSurface device** for wallpapers, Lock Screen, icons, and system UI.

---

## 4. SEP Compatibility Across Major iOS Jumps

### 4.1 Hardware Constraint on A12 (`T8020`)

- Unlike A8–A10 (`blackbird` SEPROM exploit used by `turdus merula`), **A12 (`T8020`) has no public SEPROM exploit**. You cannot load or decrypt an iOS 27 SEPOS firmware on A12 (nor does iOS 27 ship one for `d331`).
- Any iOS 27 port on A12 must therefore either:
  - **(A) Keep `22H390`'s native hardware SEPOS (`sep-firmware.d331.RELEASE.im4p`) live (`--with-sep` model)**, or
  - **(B) Run SEP-less (`KernelAKSResolver` + `KernelSEPResolver` + `KernelCredentialManagerResolver` + software keychain)**.

### 4.2 Option A: Live Older Hardware SEPOS (`22H390` SEPOS + iOS 27 Userland)

Prior art from `Liter8`, `vphone-cli`, `34306/doublera1n`, and `NyanSatan` identifies the exact compatibility walls and workarounds:

1. **`AppleSEPKeyStore` (`AKS`) UserClient ABI drift (`KernelCustomFirmwarePatchAksUnlockBag.swift`):**
   - `vphone-cli` verified that starting in **iOS 26.6+ / iOS 27**, `aks_unlock_bag` always calls `AKSUserClient::externalMethod` with **`scalarInputCount == 5`** (`scalars[3] = flags & 1`, `scalars[4] = flags`). Older `AppleSEPKeyStore.kext` builds (26.4 and earlier, including `22H390` `xnu-11417`) accept only `3` or `4` scalars and reject count `5` with `kIOReturnBadArgument` (`0xe00002c2`).
   - *Fix:* Either patch `AKSUserClient`'s `cmp w8, #4` dispatch via a kernel cave (accepting `4` or `5` and routing `5` to the count-4 path), or interpose `aks_unlock_bag` in `AppleKeyStore.framework` / `keybagd`. Every other `AKSUserClient` selector used by iOS 27 `keybagd`/`securityd`/`ctkd` against `22H390` must be audited similarly.
2. **Effaceable storage & Data Protection (`/private/var` unencrypted):**
   - Because pwned-DFU tethered boots cannot authenticate the APFS volume seal to SEPOS/iBoot in the stock manner, `/chosen/ephemeral-storage=1` and `/defaults/no-effaceable-storage=1` (`NyanSatan` `ios10dualboot.html`, `Liter8` `DeviceTreePatcher`, `doublera1n` `dt_patch.py`) run `/private/var` **unencrypted** with handle-0 system keybag disabled (`KernelAKSSelector7PassthroughResolver` returns `noPin | beenUnlocked` for handle-0 queries).
   - **Critical consequence (`Liter8` `E07` & `README.md`):** Hardware SEP passcode enrollment, APFS Content Protection (`akpu` / class keys bound to passcode), and hardware Apple Pay remain unsupported even with live SEPOS.
3. **`ctkd`, `l8sepbag.kb`, Activation (`albert`), and `libFDR`:**
   - `Liter8`'s `device/sepctkd/l8ctkd.m` + `l8sepbag.c` proves on A12 `22H390` that loading a persistent no-passcode SEPOS keybag via `aks_load_bag` restores non-zero `TKLocalSEPKey` handles on live hardware SEPOS, enabling genuine hardware **SIK attestation** (`SecKeyCreateAttestation`) and `SecKeyCreateRandomKey`/`Signature`.
   - With hardware SIK working, `l8act.dylib` (`device/realactfix/l8act.m`) enables genuine `albert.apple.com` activation (`activation_record.plist`, FairPlay `IC-Info.sisv`, APNs `DeviceCertificate`).
   - **Cross-version `libFDR` SIK pitfall (`34306/doublera1n/src/obfdr/obfdr.c`):** If FactoryData / `BBFS` was sealed with an older 65-byte SIK (130 hex chars) while newer `aks_system_key_get_public` returns >=66 bytes (causing `AMFDRDataCreateSikPubDigestIfNecessary` to SHA-384 it to 48 bytes / 96 hex chars), `_AMFDRDecodeInstPropertyMatching` fails with `propertyLength (130) != sikLength (96)`, breaking CommCenter calibration unless `AMFDRIsNonDefaultDemotionState` / `skip sik` is set.
4. **Keychain (`securityd`), `coreauthd`, and iCloud/Octagon (`CoreCDP`):**
   - **`securityd` (`Liter8` `l8keychain.m`, `doublera1n` `obkeychain.m`):** Interposing `aks_wrap_key` / `aks_unwrap_key` with `__DATA,__interpose` provides persistent AES-256-CTR + HMAC-SHA256 item crypto (`L8KC` blobs) for classes `6`, `7`, `10`, and `39`, unblocking `wifid` and `asd` (App Store).
   - **`coreauthd` (`Liter8` `l8coreauth.m`, `doublera1n` `obcoreauth.m`):** On both iOS 18 (`22H390`) and iOS 27 (`24A446`), ACM can return an empty DTO ratchet-state `NSData`, causing `LACDTORatchetSEPStateParser` to read past `NULL + 0x120`; interposing `ratchetStateFromState:` to pad short blobs to `331` (`0x14b`) bytes prevents `coreauthd` crashes.
   - **iCloud / Octagon (`Liter8` `l8icloud.m`, `l8cdp.m`):** Downgrading `akpu` (class 12) keychain items to `cku` in `akd`/`accountsd` and forcing `CDPContext._ignoreLockAssertErrors = YES` enabled iCloud sign-in and Keychain sync on A12 `22H390` `--with-sep`, though iOS 27 `securityd`/`CloudServices`/`CoreCDP` compatibility against `22H390` SEPOS is **unverified**.

### 4.3 Option B: SEP-less Mode (`seprmvr64` / `Liter8` Default)

- `Liter8`'s default A13 iOS 27 configuration stubs `AKSUserClient::start` / `externalMethod` (`KernelAKSResolver`), `AppleSEPManager` (`KernelSEPResolver`), and `AppleSEPCredentialManager` (`KernelCredentialManagerResolver`), combined with `l8keychain`, `l8coreauth`, `l8localauth` (PBKDF2 software passcode), and `l8pair`.
- This completely eliminates SEPOS/userland ABI mismatch risks at the cost of losing `albert.apple.com` activation, APNs push, iCloud/Octagon, and hardware `SecKey` attestation (while retaining App Store sign-in, Wi-Fi, software keychain, and SSH).

---

## 5. Feasibility Matrix & Critical Verification Gaps for iOS 27 on A12 (`iPhone11,6`)

| Layer | Expected Behavior (Hybrid `22H390` Kernel + iOS 27 Userland) | Primary Prior Art | Status / Unverified Gap |
| --- | --- | --- | --- |
| **BootROM / iBoot / DT** | `usbliter8` pwned DFU + `22H390` `iBSS`/`iBEC` (`preservesIM4PCompression: true`) + `DeviceTree.d331pap` | `Liter8` (`22H390` profiles), `34306/doublera1n` | **Proven** on `d331pap` `22H390`; needs `Preboot` Cryptex staging or unsealed rootfs boot-chain adjustments. |
| **XNU Shared Region** | `dyld` maps iOS 27 `dyld_shared_cache` via `_shared_region_map_and_slide_2_np` | `vphone-cli` `patch_shared_region_size.md`, `UniXNU` `darwin26-shared-region.patch` | **Unmeasured:** Must check iOS 27 `n104ap` DSC virtual size vs `xnu-11417` `SHARED_REGION_SIZE_ARM64`. |
| **Mach IPC (`mach_msg2`) & Syscalls** | `mach_msg2_trap` `MACH64_POLICY_*` bits shifted between `11417` and `12377+`; new syscalls (`pipe2`, `dup3`, `funmount`, `aio_*v`) & trap 63 | `apple-oss-distributions/xnu` diff (`11417` vs `12377`), `UniXNU` `darwin26-syscalls.patch` | **High Risk (Unverified):** Must verify which `mach_msg2` flags and syscalls iOS 27 `dyld`/`libSystem` emit on boot and shim them in `xnu-11417` or DSC. |
| **CPU ISA (`A12` v8.3 vs `A13` v8.4)** | `commpage`/`hw.optional.arm.caps` steer Function Variants; hard-coded v8.4 emissions (`JSCVT`/`DotProd`/`FlagM`/`LRCPC2`) would `SIGILL` | `dyld-1378`, `vphone-cli` `KernelCustomFirmwarePatchCSSC.swift` & `VPhoneX1Lowering.c`, `Safari26-PreAVX-Fix` | **Unmeasured:** Scan iOS 27 `n104ap` `dyld` + DSC for unconditional ARMv8.4 instructions; implement undef-trap emulator or static lowering if present. |
| **Sandbox / `launchd` / Cryptex** | `containermanagerd` exec upcall removed in 27; `Sandbox.kext` lacks 27 XPC profiles; Cryptex via `Preboot` symlink + trustcache | `vphone-cli` `ContainerUpcall` & `BackboardWirelessPerception.h`, `doublera1n` `os2-stage.sh`, `Liter8` `lhook` | **High Risk:** Check if `xnu-11417` has the `containermanagerd` upcall and identify all iOS 27 `backboardd`/`SpringBoard` sandbox denials. |
| **AGX G11P / Metal / `.metallib` / `IOMFB`** | `22H390` kernel keeps `AGXFirmwareKextG11P`, but iOS 27 lacks `AGXMetalA12.bundle`, `Metal` SPI/struct drift, `Liquid Glass` AIR shaders, and `IOMFB::SwapEnd` growth | `OCLP` (`metal_3802.py`, `tahoe_graphics.py`), `MetallibSupportPkg`, `vphone-cli` (`ios18_gpu_transport.md`, `IomfbSwap`), `nx789j` (`122 .metallib`) | **Primary Showstopper:** Transplanting `22H390` `AGXMetalA12` + `MTLCompiler` requires an `IOGPU`/`Metal` compat shim, `IOMFB::SwapEnd` conversion, and `.metallib` AIR downgrading. |
| **SEP / AKS / Activation / iCloud** | `22H390` hardware SEPOS + `aks_unlock_bag` 5-scalar kernel cave vs SEP-less mode | `Liter8` (`--with-sep`, `l8ctkd`, `l8act`, `l8keychain`), `vphone-cli` `AksUnlockBag`, `seprmvr64` | **Medium Risk:** SEP-less is low-risk; `--with-sep` requires verifying iOS 27 `AKSUserClient` selectors (including 5-scalar `aks_unlock_bag`) against `22H390`. |

---

## Primary Source References

- **Liter8 (`Xplo8E/liter8`):** `README.md`, `CODEBASE_GUIDE.md`, `Sources/Liter8Core/Firmware/IPSWManifest.swift`, `Sources/Liter8Core/Profiles/FirmwareProfile.swift`, `Sources/Liter8Core/Resolvers/Kernel/{KernelPlanResolvers,KernelSEPResolver,KernelCodeSigningResolver}.swift`, `device/{launchdhook/lhook.c,sepctkd/l8ctkd.m,sepctkd/l8sepbag.c,realactfix/l8act.m,icloudfix/l8icloud.m,cdpfix/l8cdp.m}`, `docs/aks-research/SEPLESS-AKS-RESEARCH-STORY.md`, `docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md`.
- **`Lakr233/vphone-cli`:** [`https://github.com/Lakr233/vphone-cli`](https://github.com/Lakr233/vphone-cli) — `Research/0_binary_patch_comparison.md`, `Research/Firmware/{trusted_darwinos_cryptexes,opensep_sep_rom}.md`, `Research/Guest/{ios16_bringup,ios17_bringup,ios18_gpu_transport,gpu_acceleration}.md`, `Research/KernelCustomFirmwarePatches/{patch_shared_region_size,patch_amfi_cdhash_in_trustcache}.md`, `VPhoneGuestComponents/{LaunchHook/BackboardWirelessPerception.h,LaunchHook/VPhoneMachMessage.c,LaunchHook/VPhoneX1Exception.c,LaunchHook/VPhoneX1Lowering.c,Shared/VPhoneMachPortsCompat.c,SystemHook/VPhoneIOS16Keybag.c}`, `VPhoneExecutable/VPhoneCommand/FirmwarePatcher/Kernel/CustomFirmwarePatches/{Keystore/KernelCustomFirmwarePatchAksUnlockBag,Sandbox/KernelCustomFirmwarePatchContainerUpcall,Storage/KernelCustomFirmwarePatchDiskImages2,Drivers/KernelCustomFirmwarePatchIomfbSwap,Process/KernelCustomFirmwarePatchCSSC}.swift`.
- **`wh1te4ever/super-tart-vphone-writeup`:** [`https://github.com/wh1te4ever/super-tart-vphone-writeup`](https://github.com/wh1te4ever/super-tart-vphone-writeup)
- **`Apple OSS XNU & dyld`:** [`https://github.com/apple-oss-distributions/xnu`](https://github.com/apple-oss-distributions/xnu) (tags `xnu-11417.140.69` vs `xnu-12377.121.6`: `bsd/kern/syscalls.master`, `osfmk/kern/syscall_sw.c`, `osfmk/mach/message.h`, `osfmk/ipc/mach_msg.c`, `bsd/kern/sys_ulock.c`, `bsd/kern/kern_sysctl.c`, `osfmk/arm/commpage/commpage.c`, `osfmk/arm64/proc_reg.h`), [`https://github.com/apple-oss-distributions/dyld`](https://github.com/apple-oss-distributions/dyld) (tag `dyld-1378`: `dyld/DyldDelegates.cpp`, `dyld/DyldProcessConfig.cpp`).
- **`UniXNU` / `macOS-DroidVM` / `nx789j-hakios-ios26`:** [`https://github.com/UniXNU/UniXNU`](https://github.com/UniXNU/UniXNU) (`patches/xnu-12377/{darwin26-syscalls,darwin26-kpi,darwin26-shared-region,native-4k-user-abi,native-pac-arm64-user-jop}.patch`), [`https://github.com/Droid-VM/macOS-DroidVM`](https://github.com/Droid-VM/macOS-DroidVM) (`docs/xnu-12377-port.md`, `k27/TODO.md`), [`https://github.com/GIT-LINCC/nx789j-hakios-ios26`](https://github.com/GIT-LINCC/nx789j-hakios-ios26) (`docs/{system_full_t119,gpu_g1_t117,icloud_apns_guide}.md`, `patches/gpu2/adrenometal-macho-mtlb-t58.patch`).
- **`OCLP` / `CryptexFixup` / `MetallibSupportPkg` / `RestrictEvents`:** [`https://github.com/dortania/OpenCore-Legacy-Patcher`](https://github.com/dortania/OpenCore-Legacy-Patcher) (`opencore_legacy_patcher/sys_patch/patchsets/shared_patches/{tahoe_graphics,metal_3802,non_metal,non_metal_ioaccel}.py`, `hardware/graphics/amd_legacy_gcn.py`), [`https://github.com/acidanthera/CryptexFixup`](https://github.com/acidanthera/CryptexFixup) (`CryptexFixup/kern_start.cpp`), [`https://github.com/dortania/MetallibSupportPkg`](https://github.com/dortania/MetallibSupportPkg) (`metal_libraries/metallib/patch.py`), [`https://github.com/acidanthera/RestrictEvents`](https://github.com/acidanthera/RestrictEvents), [`https://github.com/kilinccagatay/Safari26-PreAVX-Fix`](https://github.com/kilinccagatay/Safari26-PreAVX-Fix).
- **Checkm8 / `usbliter8` / Dual-Boot / SEP Toolchains:** [`https://github.com/34306/doublera1n`](https://github.com/34306/doublera1n) (`dualboot.py`, `device/os2-stage.sh`, `lib/{dt_patch,mk_osb}.py`, `src/{obkeychain/obkeychain.m,obcoreauth/obcoreauth.m,obfdr/obfdr.c}`), [`https://github.com/palera1n/palera1n`](https://github.com/palera1n/palera1n), [`https://github.com/dualra1n/dualra1n`](https://github.com/dualra1n/dualra1n), [`https://github.com/mineek/seprmvr64`](https://github.com/mineek/seprmvr64) (`src/seprmvr64.c`), [`https://github.com/LukeZGD/Semaphorin`](https://github.com/LukeZGD/Semaphorin), [`https://github.com/justtryingthingsout/seposfun`](https://github.com/justtryingthingsout/seposfun), [`https://sep.lol/`](https://sep.lol/), [`https://github.com/NyanSatan/SundanceInH2A`](https://github.com/NyanSatan/SundanceInH2A), [`https://nyansatan.github.io/run-unsupported-ios/`](https://nyansatan.github.io/run-unsupported-ios/), [`https://github.com/hack-different/apple-knowledge`](https://github.com/hack-different/apple-knowledge) (`_docs/SEP.md`, `_data/cryptex.yaml`), [`https://github.com/AthenDrakomin-hub/ios-activation-protocol-notes`](https://github.com/AthenDrakomin-hub/ios-activation-protocol-notes).
- **AGX Hardware Architecture:** [`https://github.com/AsahiLinux/docs`](https://github.com/AsahiLinux/docs) (`docs/hw/soc/agx.md`, `docs/sw/agx-driver-notes.md`).
