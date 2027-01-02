# iOS 27 Full-Port Feasibility Analysis on A12 (`T8020` / `iPhone11,6` / `d331pap`)

**Status:** Research & Architecture Assessment  
**Overall Verdict:** **BLOCKED** — A full port of the iOS 27 low-level stack (`mBoot` + `SPTM` + `TXM` + iOS 27 `xnu-13432` kernelcache + `DeviceTree` + iOS 27 `SEPOS`) onto iPhone XS Max (`iPhone11,6`, board `d331pap`, SoC `T8020` / Apple A12 Bionic) is **architecturally infeasible** across silicon, boot chain, kernel driver, and Secure Enclave boundaries.

---

## Executive Summary

Porting iOS 27 directly from the lowest supported Apple Silicon device generation (A13 Bionic / `T8030`: `iPhone12,1` `n104ap`, `iPhone12,3` `d421ap`, `iPhone12,5` `d431ap`) onto A12 Bionic (`T8020`: `iPhone11,6` `d331pap`) fails at **four independent hard architectural gates**, each of which is individually fatal even with a BootROM exploit (`usbliter8`) on the Application Processor (`AP`):

| Gate | Requirement in iOS 27 (`T8030`) | A12 Hardware / `22H390` Reality (`T8020`) | Blocker Class |
| --- | --- | --- | --- |
| **1. CPU ISA & Hardware Security** | `SPTM` (`GL2`), `TXM` (`GL1`/`GL0`), `GENTER` (`0x00201420`), `GEXIT` (`0x00201400`), `at_as1elx` (`0x00201440`), `SPRR` (`S3_6_C15_C1_*`), `GXF` (`S3_6_C15_C8..11_*`), and `AMX` (`0x002010xx` + `S3_4_C15_C1_3/4`) | `T8020` implements `ARMv8.3-A` + `APRR` (`S3_4_C15_C2_0/1/6/7`) + kernel `PPL` (`PMAP_CS`); **no `GXF`/`GL2`**, **no `SPRR`**, **no `AMX`**, **no `FEAT_BTI`** (`bti` is NOP `HINT`) | **Hard Silicon Blocker** |
| **2. Boot Chain & Handoff** | `mBoot-20457.*` stages `Ap,SecurePageTableMonitor` (`SPTM`), `Ap,TrustedExecutionMonitor` (`TXM`), `PMP` (`t8030pmp`), `lay_out_sptm_objects`, `/chosen/txm-secure-channel`, X.509/RSA-4096 cryptex props, and `kernel-ctrr-to-be-enabled` | `22H390` uses `iBoot-11881.140.96.700.4` (`StaticTrustCache` only; zero `SPTM`/`TXM`/`PMP` IM4Ps); `mBoot` (`T8030`) targets T8030 clocks/PMGR/USB-DRD and is signed only for `ApChipID=0x8030` | **Hard Bootloader & Silicon Blocker** |
| **3. Kernel Drivers & SoC MMIO** | `kernelcache.release.iphone12b` and `kernelcache.release.iphone12` (`xnu-13432.*`) ship **0** `T8020` core SoC kexts (neither `PMGR`, `CLPC`, `PCIe`, `PMPFirmware`, `USB` EHCI/OHCI/OTG, `AGXG11P`, `MobileDispH11P`, nor `ICE18` baseband) | `T8020` has distinct `usb-complex,t8020` (EHCI/OHCI/OTG vs `usb-drd,t8030` xHCI/XDCI), `AGXG11P` (`armfw_g11p`), `disp0,t8020` (`AppleAcornDisplayPMU`), `pmgr1,t8020`, `apcie,t8020`, `ICE18` baseband; Apple closed-source kexts are not compiled for `xnu-13432` | **Hard Driver / Binary Absence** |
| **4. SEPOS & BootROM Chain** | Apple stopped all `iPhone11,2`/`11,4`/`11,6`/`11,8` IPSWs at iOS `18.7.12` (`22H390`). iOS 27 `sep-firmware.n104` (`tbmr`/`tbms`, `arms=0xec0000`, `tz0s=0x7cf0000`) is GID-wrapped and `0x8030`-signed | SEP runs its own immutable `SEPROM` using A12's separate SEP `GID` key; AP `usbliter8` cannot decrypt/authenticate cross-chip `sepi` IM4Ps; A12 never receives signed iOS 27 `SEPOS` | **Hard Hardware Root-of-Trust Blocker** |

**What IS reusable:** No low-level binary component of iOS 27 (`mBoot`, `SPTM`, `TXM`, `xnu-13432` kernelcaches, `t8030pmp`, `sep-firmware`, `DeviceTree`) can execute natively on `T8020`. What Liter8 shares across `T8020` (`22H390`) and `T8030` (iOS 27) is the **host tooling architecture** (`IPSWManifest`, `FirmwareWorkflowContext`, `GuardedPatchApplier`, semantic resolvers, and userland/SSHRD provisioning pipelines), which already explicitly differentiates PPL (`T8020`) from SPTM/TXM (`T8030`).

---

## Evidence & Corpus Ledger

Every conclusion in this report is derived from direct inspection of Liter8 repository source/fixtures, Apple clean IPSW binaries, and primary open-source references (`AsahiLinux/m1n1`, `AsahiLinux/docs`, `apple-oss-distributions/xnu`, Sven Peter / Siguza hardware documentation):

### 1. Liter8 Repository Files Inspected
- Target profiles & boot plans: [`Sources/Liter8Core/Firmware/IPSWManifest.swift`](/Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Firmware/IPSWManifest.swift) (including `DeviceBootPlan` at lines `125-179`, `n104ap` `24A446` at `476-495`, `d331pap` `22H390` at `923-945`)
- Kernel fingerprints & resolver dispatch: [`Sources/Liter8Core/Profiles/FirmwareProfile.swift`](/Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Profiles/FirmwareProfile.swift) (`ios18_7_12-22H390-d331` at `127-180`; `ios27-24A435-n104ap` at `218-249`; `ios272-24B119-n104ap` at `344-376`; `ios273b1-24C5037i-n104ap` at `399-419`)
- Workflow identity & artifact packaging: [`Sources/Liter8Core/Firmware/FirmwareWorkflowContext.swift`](/Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Firmware/FirmwareWorkflowContext.swift), [`scripts/boot_artifacts.py`](/Users/tretrauit/Documents/code/Liter8/scripts/boot_artifacts.py) (`PASSTHROUGH_IMG4` `17-31`, `has_txm` `79-89`), [`scripts/device_boot.py`](/Users/tretrauit/Documents/code/Liter8/scripts/device_boot.py) (`FIRMWARE_SEQUENCE` `23-37`), [`scripts/make_cfw.py`](/Users/tretrauit/Documents/code/Liter8/scripts/make_cfw.py)
- Architecture notes, fixture oracles & tests:
  - [`README.md`](/Users/tretrauit/Documents/code/Liter8/README.md), [`CODEBASE_GUIDE.md`](/Users/tretrauit/Documents/code/Liter8/CODEBASE_GUIDE.md), [`docs/FIRMWARE_SUPPORT_GUIDE.md`](/Users/tretrauit/Documents/code/Liter8/docs/FIRMWARE_SUPPORT_GUIDE.md), [`docs/ADDING_FIRMWARE_SUPPORT.md`](/Users/tretrauit/Documents/code/Liter8/docs/ADDING_FIRMWARE_SUPPORT.md)
  - [`docs/plans/IPHONE11_4_22H390_PHASE_A.md`](/Users/tretrauit/Documents/code/Liter8/docs/plans/IPHONE11_4_22H390_PHASE_A.md), [`docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md`](/Users/tretrauit/Documents/code/Liter8/docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md), [`docs/runs/IPHONE11_6_22H390_RUNBOOK.md`](/Users/tretrauit/Documents/code/Liter8/docs/runs/IPHONE11_6_22H390_RUNBOOK.md)
  - [`docs/plans/IOS_27_24A435_RC_PATCHES.md`](/Users/tretrauit/Documents/code/Liter8/docs/plans/IOS_27_24A435_RC_PATCHES.md), [`docs/research/UNTETHERED_BOOTCHAIN.md`](/Users/tretrauit/Documents/code/Liter8/docs/research/UNTETHERED_BOOTCHAIN.md)
  - [`fixtures/22H390/README.md`](/Users/tretrauit/Documents/code/Liter8/fixtures/22H390/README.md), [`fixtures/22H390/d331pap/ibss-normal-d331pap-22H390.json`](/Users/tretrauit/Documents/code/Liter8/fixtures/22H390/d331pap/ibss-normal-d331pap-22H390.json), [`fixtures/22H390/d331pap/ibec-restore-d331pap-22H390.json`](/Users/tretrauit/Documents/code/Liter8/fixtures/22H390/d331pap/ibec-restore-d331pap-22H390.json), [`fixtures/22H390/d331pap/kernel-ppl-trust-cache-d331pap-22H390.json`](/Users/tretrauit/Documents/code/Liter8/fixtures/22H390/d331pap/kernel-ppl-trust-cache-d331pap-22H390.json)
  - [`fixtures/24A435/n104ap/ibss-normal-n104-24A435.json`](/Users/tretrauit/Documents/code/Liter8/fixtures/24A435/n104ap/ibss-normal-n104-24A435.json), [`fixtures/24A435/n104ap/ibec-restore-n104-24A435.json`](/Users/tretrauit/Documents/code/Liter8/fixtures/24A435/n104ap/ibec-restore-n104-24A435.json), [`fixtures/24A446/n104ap/kernel-tfp0-n104-24A446.json`](/Users/tretrauit/Documents/code/Liter8/fixtures/24A446/n104ap/kernel-tfp0-n104-24A446.json), [`fixtures/24B5084k/n104ap/txm-boot-n104-24B5084k.json`](/Users/tretrauit/Documents/code/Liter8/fixtures/24B5084k/n104ap/txm-boot-n104-24B5084k.json), [`fixtures/24B5084k/n104ap/kernel-restore-n104-24B5084k.json`](/Users/tretrauit/Documents/code/Liter8/fixtures/24B5084k/n104ap/kernel-restore-n104-24B5084k.json)
  - [`Tests/Liter8CoreTests/Resolvers/Kernel/KernelSEPA12VariantTests.swift`](/Users/tretrauit/Documents/code/Liter8/Tests/Liter8CoreTests/Resolvers/Kernel/KernelSEPA12VariantTests.swift)

### 2. Clean Apple Firmware Artifacts Audited Directly
- **A12 `22H390` (iOS 18.7.12, `iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore`):**
  - `BuildManifest.plist` (`d331pap`, `ApChipID=0x8020`, `ApBoardID=0x1A`)
  - `kernelcache.release.iphone11.bin` (`58,114,048` bytes, SHA-256 `181893658858bf8a...`, `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020`, `230` `LC_FILESET_ENTRY` entries)
  - `Firmware/all_flash/DeviceTree.d331pap.im4p` (`EmbeddedDeviceTrees-9747.140.47.702.1`, `207,616` B decoded, `298` nodes)
  - `Firmware/dfu/iBSS.d331p.RELEASE.im4p` & `iBEC.d331p.RELEASE.im4p` (`iBoot-11881.140.96.700.4`, `2,192,904` B uncompressed)
  - `Firmware/all_flash/sep-firmware.d331p.RELEASE.im4p` (`6,307,840` B encrypted payload)
- **A13 `24A446` (iOS 27.0.1, `iPhone12,1` / `n104ap`, `ApChipID=0x8030`, `ApBoardID=0x04`):**
  - `BuildManifest.plist`
  - `kernelcache.release.iPhone12,1` (`kernelcache.release.iphone12b`, `67,534,848` bytes, SHA-256 `813be26ab6bd1d8d...`, `xnu-13432.2.10~2/RELEASE_ARM64_T8030`, `243` `LC_FILESET_ENTRY` entries)
  - `Firmware/sptm.t8030.release` (`1,114,144` bytes)
  - `Firmware/txm.iphoneos.release` (`557,088` bytes)
  - `Firmware/dfu/iBSS.n104.RELEASE.im4p` (`mBoot-20457.2.37`, `2,563,464` B uncompressed)
  - `Firmware/all_flash/DeviceTree.n104ap.im4p` (`EmbeddedDeviceTrees-12661.2.20`, `234,960` B decoded, `322` nodes)
  - `Firmware/all_flash/sep-firmware.n104.RELEASE.im4p` (`6,963,200` B encrypted payload)
- **A13 `24B156` (iOS 27.2.1) & `24C69` (iOS 27.3):**
  - `BuildManifest.plist` (`n104ap` for `24B156` and `24C69`; `d421ap`/`d431ap` for `24C69` `iPhone12,3,iPhone12,5`)
  - `24C69` `kernelcache.release.iphone12` (`68,124,672` bytes uncompressed, `xnu-13432.62.1~10/RELEASE_ARM64_T8030`, `243` kexts)
- **Apple IPSW Catalog Check (`ipsw download ipsw --urls`):**
  - Verified across all four A12 iPhones (`iPhone11,2`, `iPhone11,4`, `iPhone11,6`, `iPhone11,8`): Apple's latest published IPSW for every A12 iPhone is **`18.7.12` (`22H390`)**, with zero iOS 26/27 builds ever released for A12.

---

## 1. CPU ISA & Hardware Security Architecture (`T8020` vs `T8030`)

### 1.1 Silicon & Microarchitecture Overview

From `AsahiLinux/docs/docs/hw/soc/soc-codenames.md`, `AsahiLinux/m1n1/src/midr.h:16-22`, `apple-oss-distributions/xnu` (`xnu-6153.141.1/pexpert/pexpert/arm64/board_config.h:149-267`, `main/osfmk/arm64/proc_reg.h:190-205`), and the inspected `22H390` vs `24A446` DeviceTrees:

- **A12 (`T8020` / `H11P` / `Cyprus`, `ApChipID=0x8020`):** `2x` `apple,vortex` P-cores (`MIDR` part `0x00B`, `cpu-impl-reg` `[0x211050000, 0x10000]`) + `4x` `apple,tempest` E-cores (`MIDR` part `0x00C`, `cpu-impl-reg` `[0x210050000, 0x10000]`). Base ARMv8.3-A with Apple PAC and **APRR** (`Access Permission Remapping Registers`), enforced by in-kernel **PPL** (`PMAP_CS`).
- **A13 (`T8030` / `H12` / `Cebu`, `ApChipID=0x8030`):** `2x` `apple,lightning` P-cores (`MIDR` part `0x012`, `cpu-impl-reg` `[0x211050000, 0x10000]`) + `4x` `apple,thunder` E-cores (`MIDR` part `0x013`, `cpu-impl-reg` `[0x210050000, 0x10000]`). Introduces Apple's proprietary **SPRR**, **GXF (`GL0`/`GL1`/`GL2`)**, and **AMX** silicon extensions on top of ARMv8.4-A + PAC.

### 1.2 Hard Silicon Blocker 1A: Guarded Exception Levels (`GXF` / `GL2`) & Proprietary Instructions

On A13+ running iOS 17+/iOS 27 (`CONFIG_SPTM`), Apple replaced XNU's in-kernel `PPL` with external **`SPTM`** (`Secure Page Table Monitor`) and **`TXM`** (`Trusted Execution Monitor`), executing in Apple's proprietary guarded execution levels (`GL2` / `GL1`).

As documented in `AsahiLinux/docs/docs/hw/cpu/sprr-gxf.md:8-30`, `apple-instructions.md:29-38`, and `m1n1/src/gxf_asm.S:7-94`, GXF is an **in-silicon hardware CPU mode** providing:
- **Lateral guarded modes (`GL1` / `GL2`)** running alongside `EL1` / `EL2` with separate banked control/exception state (`SYS_IMP_APL_VBAR_GL1` `S3_6_C15_C10_2`, `TPIDR_GL1` `C10_1`, `SPSR_GL1` `C10_3`, `ASPSR_GL1` `C10_4`, `ESR_GL1` `C10_5`, `ELR_GL1` `C10_6`, `FAR_GL1` `C10_7`, plus `_GL12` registers at `S3_6_C15_C9_2..6` and `C10_0`, and `GXF_CONFIG_EL1` `S3_6_C15_C1_2`, `GXF_STATUS_EL1` `S3_6_C15_C8_0`, `GXF_ENTER_EL1` `C8_1`, `GXF_ABORT_EL1` `C8_2`).
- **Proprietary A64 instructions** in the `0x002014xx` space:
  - **`GENTER`** (`0x00201420 | imm5`) — traps/enters `GLx` at `GXF_ENTER_ELx` (`S3_6_C15_C8_1`).
  - **`GEXIT`** (`0x00201400`) — exits guarded mode back to `ELx`.
  - **`at_as1elx`** (`0x00201440 | rA`) — proprietary guarded/EL address-translate query returning `[63:56]` MAIR attrs, `[..:12]` PA, `[11:0]` fault/status flags (`AsahiLinux/docs/docs/hw/cpu/apple-instructions.md:33-38`).

#### Direct Binary Verification (`__TEXT_EXEC` & `__TEXT_BOOT_EXEC`)

Scanning executable segments across clean firmware images directly proves that iOS 27 `SPTM`, `TXM`, and `xnu-13432` kernelcaches **unconditionally execute** GXF, SPRR, and AMX primitives that **do not exist** in A12 `T8020` binaries or hardware:

| Binary (`Build` / `Target`) | Mach-O `cpusubtype` | Segments (`__DATA_SPTM` / `__TEXT_BOOT_EXEC`) | `genter` (`0x00201420`) | `gexit` (`0x00201400`) | `at_as1elx` (`0x00201440`) | `0xd4e00000` (Alt SPTM Dispatch) | `amx` (`0x002010xx`) | `bti` (`0xd503241f..`) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `22H390` KC (`T8020` `iPhone11,x`) | `0x2` | Absent (7 segs) | **0** | **0** | **0** | **0** | **0** | 64,091 |
| `24A446` KC (`T8030` `iPhone12,1`) | `0xc0000002` | **Present** (`__DATA_SPTM`, `__TEXT_BOOT_EXEC`) | **174** | 0 | 0 | **174** | **163** | 164,887 |
| `24C69` KC (`T8030` `iPhone12,3/5`) | `0xc0000002` | **Present** (`__DATA_SPTM`, `__TEXT_BOOT_EXEC`) | **175** | 0 | 0 | **175** | **163** | 165,661 |
| `24A446` `sptm.t8030.release` | `0xc0000002` | Standalone (`__LATE_CONST`, `__BOOTDATA`, etc.) | **1** | **4** | 0 | 0 | 0 | 232 |
| `24A446` `txm.iphoneos.release` | `0xc0000002` | Standalone (`__TEXT_BOOT_EXEC` present) | 0 | 0 | **1** | **7** | 0 | 1,153 |

| Binary | `APRR` (`S3_4_C15_C2_0/1/6/7`) | `SPRR` (`S3_6_C15_C1/3_*`) | `GXF_GL` (`S3_6_C15_C8..11_*`) | `AMX_CTL`/`AMX_STATE` (`S3_4_C15_C1_3/4`) | `CTRR_A_EL1` (`S3_4_C15_C2_2..5`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `22H390` KC (`T8020`) | **49** | **0** | **0** | **0** | 12 |
| `24A446` KC (`T8030`) | **0** | **47** | **1** | **23** | 2 |
| `24C69` KC (`T8030`) | **0** | **47** | **1** | **23** | 2 |
| `24A446` `sptm.t8030.release` | **0** | **53** | **167** | 0 | 6 |

*(Note: Early naive segment scans matched `0x002010xx` constants in non-exec data; restricting strictly to `__TEXT_EXEC` / `__TEXT_BOOT_EXEC` confirms `22H390` has **0** AMX instructions, **0** AMX sysreg accesses, **0** GXF/SPRR instructions/sysregs, and relies exclusively on `APRR` (`49` occurrences).)*

Disassembly of `24A446` binaries proves this dependency is unconditional at the very first boot instructions:
1. **`sptm.t8030.release` initialization (`0x97af4..0x97b2c`)**:
   - Enables SPRR/GXF (`mov x1, #1; msr S3_6_C15_C1_1, x1; mov x1, #1; msr S3_6_C15_C1_2 [GXF_CONFIG_EL1], x1`), issues `isb`, immediately executes **`GENTER` (`0x00201420`)** at `0x97b0c`, switches stacks (`SP_EL1`), and programs `S3_6_C15_C1_7` (`SPRR_PERM_EL12`). On `T8020`, writing unimplemented `S3_6_C15_C1_*` and executing `0x00201420` raises an immediate `Undefined Instruction` / `EC=0x00` synchronous fault before SPTM can even initialize.
2. **XNU SPTM cold-boot entry (`osfmk/arm64/sptm/start_sptm.s:68-161` & `24A446` KC `0x39d7b60..0x39d7b98`)**:
   - In iOS 27 XNU (`__TEXT_BOOT_EXEC`), `_start` (`start_sptm.s:71-160`) does not bring up the MMU or PPL; it sets early stacks, rebases/signs pointers, programs `VBAR_EL1`, and issues `SPTM_DOMAIN_ENTER x16` to invoke `SPTM_FUNCTIONID_FIXUPS_COMPLETE` so `SPTM` retypes `__TEXT_EXEC` as executable.
   - The `24A446` KC dispatch stub at file offset `0x39d7b60` (`0xfffffff00a9dbb60`) executes:
     ```asm
     0xfffffff00a9dbb88: cbnz w8, .+0x34     ; runtime-switchable branch to 0xd4e00000
     0xfffffff00a9dbb8c: .long 0x00201420    ; GENTER into GL2 SPTM
     ...
     0xfffffff00a9dbb94: .long 0xd4e00000
     ```
     There is **no** fallback to in-kernel `PPL` (`pmap_ppl_*`); `24A446` KC (`__DATA_SPTM`) expects an active GL2 `SPTM` to handle `174` distinct GXF domain-entry stubs across `__TEXT_EXEC`.
3. **`txm.iphoneos.release` (`0x61b7c..0x61ba0`)**:
   - Calls **`0x00201440`** (`at_as1elx`) at `0x61b84` for hardware-assisted translation inside GL0/GL1 TXM, an instruction unsupported on `T8020`.

### 1.3 Hard Silicon Blocker 1B: `APRR` (`T8020`) vs `SPRR` (`T8030+`)

- **A12 (`T8020`) uses APRR:** Confirmed in `xnu-6153.141.1/osfmk/arm64/start.s:42-68,165-183` (`APRR_EL1` `S3_4_C15_C2_1`, `APRR_EL0` `S3_4_C15_C2_0`, `APRR_SHADOW_MASK_EN_EL1`), `22H390` KC (`49` `S3_4_C15_C2_0/1/6/7` instructions), and `AsahiLinux/docs/docs/hw/cpu/system-registers.md:94-103`. `APRR` masks/strips permissions on top of standard ARM PTE bits and uses trampoline sequences inside XNU (`PPL`) to toggle `APRR_EL1_PPL` vs `APRR_EL1_DEFAULT`.
- **A13 (`T8030`) replaced APRR with SPRR (`S3_6_C15_C1_*`):** As verified in `AsahiLinux/docs/docs/hw/cpu/sprr-gxf.md:33-92` and `m1n1/src/cpu_regs.h:698-720`, SPRR remaps `{AP[1], AP[0], UXN, PXN}` (with `UXN`/`PXN` flipped relative to APRR!) into a 4-bit attribute table (`{GL[1], GL[0], EL[1], EL[0]}` inside `SPRR_PERM_EL0`/`EL1`/`EL12`), enforces lock bits (`SPRR_CONFIG_LOCK_PERM`, `SPRR_CONFIG_LOCK_KERNEL_PERM`), and binds directly to `GL1`/`GL2` permission splits.
- `24A446` and `24C69` kernelcaches contain **0 `APRR` instructions** and `47` `SPRR` accesses (`53` in `sptm.t8030.release`). None of these registers exist in `T8020` silicon (`m1n1/src/utils.c:195-198` confirms `supports_gxf()` depends on both `AIDR_EL1_GXF` and `cpu_features->mmu_sprr`).

### 1.4 Hard Silicon Blocker 1C: `AMX` Matrix Coprocessor Extension

In `24A446` (`iPhone12,1`) and `24C69` (`iPhone12,3/5`) kernelcaches, `com.apple.kernel` (`__TEXT_EXEC`) directly executes **163 `AMX` (`0x002010xx`)** instructions and **23 accesses to `SYS_IMP_APL_AMX_STATE_T` (`S3_4_C15_C1_3`) / `SYS_IMP_APL_AMX_CTL_EL1` (`S3_4_C15_C1_4`)** (for kernel context save/restore / management; see `m1n1/src/cpu_regs.h:14-18` and `AsahiLinux/docs/docs/hw/cpu/apple-instructions.md:22`).  
On `22H390` (`T8020`), `KC22 __TEXT_EXEC` has **0** AMX instructions and **0** AMX sysreg accesses. Apple introduced `AMX` in A13 (`T8030`, Lightning/Thunder — also referenced by the T8030 erratum comment in `xnu-6153.141.1/osfmk/arm64/start.s:1357`: *"Incorrect fusing of a direct branch with AMX/EAS instruction"* under `#if defined(APPLELIGHTNING)`). Executing `0x002010xx` or accessing `S3_4_C15_C1_3/4` on `T8020` traps with an undefined/illegal instruction exception.

### 1.5 Precision Check on `FEAT_BTI` (`bti c`), `PAC`, and `cpusubtype`

Careful verification avoids misattributing the blocker to `BTI`:
- **Compiler `BTI` landing pads are NOT the primary trap on `T8020`:** Both `24A446` (`164,887` `bti`s) and `22H390` (`64,091` `bti`s) contain `BTI` opcodes (`0xd503241f..`, see also `docs/plans/IOS_27_24A435_RC_PATCHES.md:51-91` noting `87,629` `BTI C; PACIBSP` pairs in `24A435`). Because ARM `BTI` instructions reside in the `HINT` encoding space (`0xd503201f..0xd50327ff`), CPUs prior to `FEAT_BTI` (`T8020` ARMv8.3-A, per `fixtures/22H390/README.md:155-159`) execute them as `NOP`.
- **Direct check of `SPTM24` `SCTLR_EL1` programming:** In `sptm.t8030.release` at `0x90194..0x901a4`, `SCTLR_EL1` is initialized to `0x3454593d` (bits `[0, 2, 3, 4, 5, 8, 11, 12, 14, 18, 20, 22, 26, 28, 29]`), while `0xa7894` reads `ID_AA64PFR1_EL1` (`0xa82dc`) into `sptm_bootstrap_args_xnu_t + 0x28` (and `0xa6e00` tests `CSV2_frac` bits `[35:32]`). Meanwhile XNU's shared `arm64e` kernel headers define `SCTLR_BT1_ENABLED` (`1ULL << 36`, `xnu/main/osfmk/arm64/proc_reg.h:591,702-708`). Thus `BTI` itself degrades gracefully on pre-8.5 cores unless an illegal `BT0`/`BT1` policy trap occurs, whereas **`GXF`, `SPRR`, and `AMX` fail unconditionally on `T8020`**.
- **Mach-O `cpusubtype`:** `22H390` KC carries `cpusubtype=0x2` (`CPU_SUBTYPE_ARM64E`), whereas `24A446` KC, `24C69` KC, `SPTM24`, and `TXM24` carry `cpusubtype=0xc0000002` (signed `arm64e` kernel ABI / ptrauth version bitmask; `T8030` vs `T8020` `arm64e` `HAS_APPLE_PAC` revisions — `T8030` added `FEAT_PAuth2`/FPAC enhancements per ARMv8.4). *(Note: exact hardware `ID_AA64ISAR1_EL1.API` nibble on `T8030` silicon was not probed on live hardware in this session, though `cpusubtype=0xc0000002` vs `0x2` in Mach-O headers is directly observed.)*

---

## 2. Boot Chain Comparison (`22H390` A12 vs iOS 27 `24A446`/`24B156`/`24C5037i`/`24C69` A13)

### 2.1 `BuildManifest.plist` & Staged Boot Components

Comparing clean `BuildManifest.plist` Erase identities across `22H390` (`d331pap`) and iOS 27 (`24A446` `n104ap`, `24B156` `n104ap`, `24C69` `n104ap`/`d421ap`/`d431ap`), alongside `Sources/Liter8Core/Firmware/IPSWManifest.swift:476-495,923-945`, `scripts/boot_artifacts.py:17-31,79-89`, and `scripts/device_boot.py:23-37`:

| Manifest Key / Stage | `22H390` (`18.7.12` `d331pap`, `0x8020`) | `24A446` (`27.0.1` `n104ap`, `0x8030`) & `24B156`/`24C69` | Boot Architectural Impact |
| --- | --- | --- | --- |
| Manifest Identity Keys | `76` keys | `89` keys (`+13` new keys) | New SPTM, TXM, PMP, BMU, Rap (UWB) assets |
| `iBSS` / `iBEC` / `LLB` / `iBoot` | `iBoot-11881.140.96.700.4` (`2,192,904` B raw; `1,513,550` B IM4P LZFSE) | `mBoot-20457.2.37` (`2,563,464` B raw; `1,645,578` B IM4P LZFSE) | Different major iBoot generation (`mBoot`), SoC init, and stage-1 handoff |
| `Ap,SecurePageTableMonitor` | **ABSENT** | `Firmware/sptm.t8030.release.im4p` (`SPTM.img4`, tag `sptm`, `1,114,144` B raw) | Required to boot iOS 27 XNU (`_start` in `start_sptm.s`) |
| `Ap,RestoreSecurePageTableMonitor` | **ABSENT** | Present | Restore-mode SPTM |
| `Ap,TrustedExecutionMonitor` | **ABSENT** | `Firmware/txm.iphoneos.release.im4p` (`TXM.img4`, `557,088` B raw) | Replaces kernel PPL trust-cache / code-signing (`TXMPlanResolvers`) |
| `Ap,RestoreTrustedExecutionMonitor` | **ABSENT** | Present | Restore-mode TXM |
| `PMP` | **ABSENT** (handled by `AppleT8020PMPFirmware` kext in KC) | `Firmware/pmp/t8030pmp.im4p` (`PMP.img4`, tag `pmpf`) | `22H390` `DeviceBootPlan` explicitly lists `["Ap,SecurePageTableMonitor", "PMP"]` as absent/optional (`IPSWManifest.swift:943`) |
| `StaticTrustCache` | `094-32673-046.dmg.aea.trustcache` (`StaticTrustCache.img4`, `trst`); **`normalBootUsesStaticTrustCache: true`** (`IPSWManifest.swift:941`) | `043-70213-665.dmg.aea.trustcache`; **`normalBootUsesStaticTrustCache: false`** | On A12 `22H390`, PPL verifies static trust cache (`KernelPPLTrustCacheResolver`); on A13 iOS 27, TXM governs trust caches & constraints (`txm-boot-*`, `KernelBootPolicyResolver`) |
| `KernelCache` | `kernelcache.release.iphone11` (`58,114,048` B) | `kernelcache.release.iphone12b` (`67,534,848` B in `24A446`) / `iphone12` (`68,124,672` B in `24C69`) | `24A435`/`24A437`/`24A446`/`24B156`/`24C5037i` all profile `xnu-13432.* /RELEASE_ARM64_T8030` (`FirmwareProfile.swift:218-419`) |
| `DeviceTree` | `DeviceTree.d331pap.im4p` (`EmbeddedDeviceTrees-9747.140.47.702.1`) | `DeviceTree.n104ap.im4p` (`EmbeddedDeviceTrees-12661.2.20`) | Missing iOS 27 `/chosen` properties (`txm-secure-channel`, `cryptex1-*`, etc.) |
| `SEP` | `sep-firmware.d331p.RELEASE.im4p` (`6,307,840` B) | `sep-firmware.n104.RELEASE.im4p` (`6,963,200` B) | Chip-bound GID & personalization (`ApChipID`) |

### 2.2 `iBSS` / `iBEC` / `mBoot` Internals, Boot-Args, and Compression

Inspecting extracted `iBSS.d331p.RELEASE` (`22H390`) vs `iBSS.n104.RELEASE` (`24A446`) strings and Liter8's resolver fixtures (`fixtures/22H390/d331pap/ibss-normal-d331pap-22H390.json`, `ibec-restore-d331pap-22H390.json`, `fixtures/24A435/n104ap/ibss-normal-n104-24A435.json`, `ibec-restore-n104-24A435.json`):

1. **`iBoot-11881.140.96.700.4` (`22H390`) cannot bootstrap `SPTM` / `TXM`:**
   - `iBSS.n104` (`mBoot-20457.2.37`) explicitly contains `lay_out_sptm_objects`, `sptm-path`, `txm-path`, `SPTM-uuid-offset`, `kernel-ctrr-to-be-enabled`, `PMP.img4` (`fpmp`/`pmpr`/`pmgr_disable_pmp_pmc`), and `iboot-stage-one-tag`.
   - `iBSS.d331p` & `iBEC.d331p` (`iBoot-11881.140.96.700.4`) have **none** of those symbols (`0` hits for `sptm`, `txm`, `lay_out_sptm_objects`, `kernel-ctrr-to-be-enabled`). Even if `SPTM.img4` and `TXM.img4` are uploaded over USB, `iBoot-11881` on `d331pap` does not understand SPTM/TXM memory layout (`SPTM-uuid-offset`), CTRR bootstrap, or the `bootx` jump into SPTM (`boot_args` + `sptm_bootstrap_args`).
2. **`mBoot-20457.*` (`T8030`) cannot run on `T8020`:**
   - `T8030` `iBSS` initializes `T8030` PMGR/PLL/DRAM timings, pinmux, display controller (`skipDisplayInitialization` / `ibec-ignore-pinot` in `IPSWManifest.swift:489-490`), and **`usb-drd,t8030`** (Synopsys xHCI/XDCI), whereas `T8020` DFU/iBoot runs on **`usb-complex,t8020`** (Synopsys OTG / EHCI / OHCI) and `pmgr1,t8020` (`DisplayPMU` Acorn on `i2c3` vs Chestnut on `i2c2`).
   - Additionally, `SecureROM` / LLB enforces `ApChipID=0x8030` signatures for normal boot, and `22H390` `d331pap` specifically requires `preservesIM4PCompression: true` (`IPSWManifest.swift:940`, `docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md:177-179`).
3. **Boot-Args and `DeviceTree /chosen` Schema Divergence:**
   - Although Liter8 injects identical normal `boot-args` strings (`-v debug=0x2014e launchd_unsecure_cache=1 wdt=-1`) in [`ibss-normal-d331pap-22H390.json:32`](/Users/tretrauit/Documents/code/Liter8/fixtures/22H390/d331pap/ibss-normal-d331pap-22H390.json#L32) and [`ibss-normal-n104-24A435.json:32`](/Users/tretrauit/Documents/code/Liter8/fixtures/24A435/n104ap/ibss-normal-n104-24A435.json#L32), and `ibec-restore` adds `-v wdt=-1 rd=md0 -restore` on `n104ap` ([`ibec-restore-n104-24A435.json:32`](/Users/tretrauit/Documents/code/Liter8/fixtures/24A435/n104ap/ibec-restore-n104-24A435.json#L32)) vs only ASN.1/nonce patches on `22H390` `iBEC` ([`ibec-restore-d331pap-22H390.json:1-32`](/Users/tretrauit/Documents/code/Liter8/fixtures/22H390/d331pap/ibec-restore-d331pap-22H390.json#L1-L32)), the underlying `DeviceTree` `/chosen` handoff differs materially.
   - `DeviceTree.n104ap` (`24A446`) adds 8 `/chosen` properties completely absent from `DeviceTree.d331pap` (`22H390`):
     - `txm-secure-channel: 1` (paired with `TXM_SEP_SECURE_CHANNEL` in `sptm.t8030.release` and `txm.secure-channel.*` patched in [`txm-boot-n104-24B5084k.json:41-51`](/Users/tretrauit/Documents/code/Liter8/fixtures/24B5084k/n104ap/txm-boot-n104-24B5084k.json#L41-L51))
     - `cryptex1-certificate-format: x509`, `cryptex1-key-scheme: rsa4096`
     - `secureboot-certificate-format: x509`, `secureboot-key-scheme: rsa4096`
     - `cs-system-policy: default`, `darwinos-userspace-reboot: 0`, `image4-cert-type: 0`
   - In `22H390`, `iBoot-11881` does not populate `txm-secure-channel`, X.509/RSA-4096 Cryptex/SecureBoot properties, or `/chosen/carveout-memory-map` SPTM/TXM carveouts (`FirmwareProfile.swift:127-180` vs `218-419`).

---

## 3. Kernel Drivers & SoC MMIO Analysis (`T8020` vs iOS 27 `T8030`)

### 3.1 Does Apple Compile `T8020` Kexts into iOS 27 Kernelcaches? — **NO**

We parsed all `LC_FILESET_ENTRY` bundle IDs from BOTH iOS 27 A13 kernelcaches (`24A446` `kernelcache.release.iphone12b` for `iPhone12,1`, `243` kexts; **and** `24C69` `kernelcache.release.iphone12` for OLED `iPhone12,3`/`iPhone12,5`, `243` kexts) and diffed them against `22H390` `kernelcache.release.iphone11` (`230` kexts).

**Result:** Apple **completely stripped all `T8020`-specific SoC kexts** from both `kernelcache.release.iphone12b` and `kernelcache.release.iphone12`:

- **Absent in BOTH `24A446` (`iphone12b`) and `24C69` (`iphone12`) iOS 27 kernelcaches (confirmed `0` occurrences of driver binaries & `0` literals for `AppleT8020PMGR`, `AppleMobileDispH11P`, `AGXG11P`, `AppleT8020USB`, `apcie,t8020`, `disp0,t8020`, `usb-complex,t8020`, `pmgr1,t8020`):**
  - **Core SoC / Clocks / Power:** `com.apple.driver.AppleT8020`, `com.apple.driver.AppleT8020PMGR`, `com.apple.driver.AppleT8020CLPCv3`, `com.apple.driver.AppleT8020PPM`, `com.apple.driver.AppleT8020SOCTuner`, `com.apple.driver.AppleT8020PMPFirmware`, `com.apple.driver.AppleVortexErrorHandler`, `com.apple.driver.AppleMCA2-T8020`
  - **USB Host / Device / PHY:** `com.apple.driver.AppleT8020USB`, `com.apple.driver.usb.AppleUSBHostT8020`, `com.apple.driver.usb.AppleUSBEHCI`, `com.apple.driver.usb.AppleUSBOHCI`, `com.apple.driver.AppleUSBHSIC` (replaced by `AppleT8030TypeCPhy`, `AppleT8027USB`/`TypeCPhy`, `AppleUSBXDCI`, `AppleUSBXDCIARM`, `AppleSynopsysUSBXHCI`, `AppleUSBXHCI`)
  - **GPU (AGX):** `com.apple.AGXG11P`, `com.apple.AGXFirmwareKextG11PRTBuddy` (replaced by `AGXG12P`, `AGXFirmwareKextG12PRTBuddy`; `armfw_g11p.im4p` vs `armfw_g12p.im4p`)
  - **Display Controller & PMU:** `com.apple.driver.AppleMobileDispH11P` is absent in both `iphone12b` and `iphone12` (replaced by `AppleMobileDispH12P`). Note: `24C69` `kernelcache.release.iphone12` (`d421ap`/`d431ap`, OLED 11 Pro) does retain `AppleSummitLCD` and `AppleAcornDisplayPMU` for its OLED panel, whereas `iphone12b` (`n104ap`, LCD) ships `ApplePinotLCD` + `AppleChestnutDisplayPMU`, **but neither includes `AppleMobileDispH11P`**!
  - **PCIe & Baseband:** `com.apple.driver.AppleT8020PCIe`, `AppleBasebandD101`, `AppleBasebandD20`, `AppleBasebandPCI`, `AppleBasebandPCIICEControl`, `AppleBasebandPCIICEPDP`, `AppleBasebandPCIMAVControl`, `AppleBasebandPCIMAVPDP` (replaced by `AppleT8030PCIe`, `AppleBasebandI19`, `AppleConvergedIPCBBControl`, `IOACIPCFamily`)
  - **Audio / Charger / Touch / Haptics:** `AppleCS42L75Audio` (vs `CS42L77Audio`), `AppleHapticsSupportCallan` (vs `LEAP`), `AppleIDBusCharger`, `AppleEmbeddedTouchEEPROM`, `AppleAD5860` (moved to `AppleAOPAD5860`)

- **Important Nuance — Why `AppleT8020DART`, `AppleH11ANEInterface`, and `t8020dart_validation.c` Appear in A13 iOS 27 Binaries:**
  - `24A446` `sptm.t8030.release` contains `t8020dart_validation.c` (`validate_t8020dart_smmu_window`, `SPTM_T8020_DART_MAP`), and both `24A446` and `24C69` kernelcaches include `com.apple.driver.AppleT8020DART` and `com.apple.driver.AppleH11ANEInterface`.
  - Direct inspection of `DeviceTree.n104ap` (`24A446`) proves why: Apple **reused the `dart,t8020` IOMMU IP and `ane,t8020` ANE compatible binding on A13 `T8030` silicon**. Their presence is A13 hardware compatibility, **not** A12 `T8020` support (`SPTM24` itself only lists `dart,t8110`, `dart,gen3`, `dart,t6000` in its DART-restriction lookup plus `t8020dart` IOMMU tables).

### 3.2 SoC Peripheral & MMIO Matrix (`DeviceTree.d331pap` vs `DeviceTree.n104ap`)

Direct comparison of decoded DeviceTree nodes (`/arm-io/*` `compatible` strings and `reg` MMIO apertures):

| Subsystem | `22H390` `d331pap` (`T8020`) | `24A446` `n104ap` (`T8030`) | Compatibility / Notes |
| --- | --- | --- | --- |
| **AIC** | `aic,1` (`0x3b100000+0x8000`, `0x3b108000+0x1000`) | `aic,1` (`0x3b100000+0x8000`, `0x3b108000+0x1000`) | MMIO matches (`AICv1`), shared architecture |
| **PMGR / CLPC / PPM** | `pmgr1,t8020`, `clpc,t8020`, `ppm,t8020`, `soc-tuner,t8020` (`0x3b000000+0x100000`, `0x3d200000+0x100000`, `0x3d004000+0x1000`) | `pmgr1,t8030`, `clpc,t8030`, `ppm,t8030`, `soc-tuner,t8030` + `btm,pmgr` (same base `0x3b000000`) | **Incompatible clock/power-domain tables & kexts missing in iOS 27 KC** (`AppleT8020PMGR` etc. absent) |
| **USB Complex** | `usb-complex,t8020`, `usb-device,t8020`, `usb-ehci,t8020` (`0x200000+0x10000`), `usb-ohci,t8020` (`0x300000+0x10000`) | `usb-drd,t8030` / `t8027` (`0x39010000+0x10000`, `0x39020000+0x10000`, `0x3901c000+0x1800`) + `dart-usb` | **Completely different USB silicon & drivers** (EHCI/OHCI/OTG vs xHCI/XDCI DRD at different MMIO) |
| **ANS2 (NVMe)** | `iop,ascwrap-v2` (`0x77400000+0xc000`, `0x77050000+0x4000`, `0x7ad20044+0x4`), `iop-nub,rtbuddy-v2` | `iop,ascwrap-v2` (`0x77400000+0xc000`, `0x77050000+0x4000`, `0x7ad20044+0x4`), `iop-nub,rtbuddy-v2` | Shared MMIO layout, **but** iOS 27 `SPTM` validates NVMe SHA packed writes (`validate_nvme_sha_packed_write_config`) & SART (`dart` / `sart,coastguard`) |
| **AGX (GPU)** | `gpu,t8020` (`0x4000000+0x100000`, `0x4d00000+0x20000`), `gfx-asc`, FW `armfw_g11p.im4p` | `gpu,t8030` (`0x4000000+0x100000`, `0x4d00000+0x20000`), `gfx-asc`, FW `armfw_g12p.im4p` | **Incompatible GPU generation & firmware** (G11P vs G12P; `AGXG11P` kext absent in iOS 27 KC; `SPTM24` enforces `agx-address-space-mgmt-mode` / `ttbat_lock`) |
| **Disp0 / Display PMU** | `disp0,t8020` (`0x30000000+0x2f0000`), `i2c3/display-pmu` (`display-pmu,acorn`) | `disp0,t8030` (`0x30000000+0x2fc000`), `i2c2/display-pmu` (`display-pmu,chestnut`) | Different register window (`0x2f0000` vs `0x2fc000`), **`AppleMobileDispH11P` absent** in iOS 27 KC |
| **PCIe / Baseband** | `apcie,t8020` (`0x610000000+0x1000000`, `0x600000000+0x4000`, `0x600080000+0x18000`), `ICE18-7.03.02` | `apcie,t8030` (`0x610000000+0x1000000`, `0x600000000+0x4000`, `0x600080000+0x90000`), `ICE19-8.00.00` | Config-space aperture expanded (`0x18000` -> `0x90000`); **`AppleT8020PCIe` & `ICE18` kexts absent** |
| **PMP** | `iop,ascwrap-v2` (`0x3bc00000`, `0x3b850000`, `0x3b500000+0x40000`), FW in `AppleT8020PMPFirmware` kext | `iop,ascwrap-v2` (`0x3b500000+0x60000`), external `PMP.img4` (`t8030pmp.im4p`) + `ApplePMPFirmware` | Different SRAM aperture & FW delivery mechanism |
| **ISP / ANE / AVE / AOP / SIO** | `isp,t8020` (`0x2a000000+0x1e8d000`), `ane,t8020`, `ave2`, `aop` (`0x4ae00000+0x190000`), `sio`, `dart-*` (`dart,t8020`) | `isp,t8030` (`0x2a000000+0x1f09000`), `ane,t8020`, `ave2`, `aop` (`0x4ae00000+0x1e0000`), `sio`, `dart,t8020` + `dart-rsm` | Shared `ANE`/`SIO`/`DART`, shifted ISP/AOP firmware (`quin` vs `metis`, `petra` vs `zelus`) & sizes |
| **SEP** | `iop,t8020`, `iop,t8015`, `iop-nub,sep` | `iop,t8030`, `iop,t8015`, `iop-nub,sep` | Distinct SoC SEP IP binding |
| **MCC / UART / Dock** | `mcc,t8020`, `uart0` (`uart-1,samsung`), **no `dockchannel-uart` node** | `mcc,t8030`, `uart0`, **`dockchannel-uart`** (`0x3d128000+0x10000`) | Different memory controller (`mcc,t8020` vs `mcc,t8030`) & debug UART layout |

Because closed-source IOKit drivers (`AppleT8020PMGR`, `AppleT8020PCIe`, `AppleT8020USB`, `AGXG11P`, `AppleMobileDispH11P`, `AppleT8020PMPFirmware`, etc.) are **absent** from iOS 27 kernelcaches, booting `xnu-13432` on `T8020`—even abstracting CPU ISA blockers—would fail immediately on PMGR/clock gating, USB connectivity (including DFU/ramdisk handoff), GPU/display bringup, PCIe/baseband/Wi-Fi, and power management. Moreover, KPIs between XNU 11417 (iOS 18) and XNU 13432 (iOS 27) + `arm64e` SPTM ABI mean `22H390` kexts cannot simply be re-linked into an iOS 27 fileset kernelcache without full binary rewriting.

---

## 4. SEPOS & BootROM Chain (`sep-firmware` & Hardware Root of Trust)

### 4.1 IM4P Structure & Personalization

Direct `ipsw img4 im4p info` inspection of clean `sepi` IM4Ps reveals:
- **`22H390` (`d331pap` / A12):** `sep-firmware.d331p.RELEASE.im4p`, payload `6,307,840` B, **Encrypted: true** (Production + Development KBAGs), `impl1` encodes `arms=0x01190000`, `tz0s=0x0b548000`, with **no** `tbmr`/`tbms` properties.
- **`24A446` (`n104ap` / A13):** `sep-firmware.n104.RELEASE.im4p`, payload `6,963,200` B, **Encrypted: true** (Production + Development KBAGs), `impl1` encodes `arms=0x00ec0000`, `tz0s=0x07cf0000`, plus **`tbmr` (`0x100` bytes)** and **`tbms` (`0x100` bytes)** trust-boot measurement properties.

### 4.2 Why iOS 27 SEPOS Cannot Run on A12 SEP Hardware

1. **No Apple iOS 27 SEP Signing for `ApChipID=0x8020`:** Apple never built an iOS 27 IPSW for any A12 iPhone (`iPhone11,2`, `11,4`, `11,6`, `11,8` stop at `22H390` / `18.7.12`). Without an Apple-signed `APTicket` (`IM4M`) matching `ApChipID=0x8020`, `ECID`, `SepNonce`, and `rsep` digest, A12's SEP rejects unpersonalized `sepi` payloads.
2. **Independent `SEPROM` Root of Trust & Separate SEP `GID` Key:** Unlike the Application Processor (`AP`), where `usbliter8` bypasses `SecureROM` signature verification (`IMG4` `IM4M`) on `iBSS`, an AP BootROM exploit **does not compromise the SEP** (`AsahiLinux/docs/docs/hw/soc/sep.md:24-30,84-88`):
   - `sep-firmware` is AES-encrypted inside its `KBAG` using the SoC's **dedicated SEP `GID` hardware key**, separate from the AP `GID`.
   - During `XNU` -> `SEP` boot (`Boot255`/`Boot254` `rsepfirmware`), the immutable **`SEPROM`** authenticates and decrypts the `sepi` `IMG4` itself inside hardware-isolated `TZ0` memory (`tz0s=0x0b548000` on `d331p` vs `0x07cf0000` on `n104`) and panics on invalid `IMG4` authentication.
   - Therefore, A12's `SEPROM` cannot decrypt A13-wrapped (`T8030`) `sep-firmware.n104.RELEASE.im4p`, nor accept forged/patched manifests without a separate SEP hardware/ROM exploit.

### 4.3 Can `22H390` (`18.7.12`) SEPOS Service an iOS 27 Kernel?

- As noted in `AsahiLinux/docs/docs/hw/soc/sep.md:131-135`, `SKS` IPC normally negotiates backwards compatibility when a *newer* SEPOS runs with an *older* host OS (the normal dual-boot / macOS scenario), **not** the inverse (an older iOS 18.7.12 SEPOS running under an iOS 27 host).
- Meanwhile, concrete evidence in the codebase shows `AppleSEPManager` / SEP security bindings evolved in iOS 27:
  - `DeviceTree.n104ap` (`24A446`) adds `/chosen/txm-secure-channel = 1`, `sptm.t8030.release` embeds `TXM_SEP_SECURE_CHANNEL`, and [`txm-boot-n104-24B5084k.json:41-51`](/Users/tretrauit/Documents/code/Liter8/fixtures/24B5084k/n104ap/txm-boot-n104-24B5084k.json#L41-L51) explicitly patches `txm.secure-channel.*`. `22H390` `d331pap` has no `TXM` and no `tbmr`/`tbms` properties in `sep-firmware.d331p`.
  - [`Tests/Liter8CoreTests/Resolvers/Kernel/KernelSEPA12VariantTests.swift:67-82`](/Users/tretrauit/Documents/code/Liter8/Tests/Liter8CoreTests/Resolvers/Kernel/KernelSEPA12VariantTests.swift#L67-L82) documents two `AppleSEPManager` routines (`didTimeout` and `prngReseed`) present in `xnu-11417` (`22H390`) that are recorded absent in the iOS 27 anchor shapes.
- **Boundary of Verified Fact:** Because both `sep-firmware.d331p` and `sep-firmware.n104` are KBAG-encrypted and cannot be decrypted here, the internal `SEPOS` applet/endpoint (`sks`, `xarm`, `scrd`, `sbio`, `sse`) IPC version floor between `22H390` SEPOS and iOS 27 `xnu-13432` is **unverified** directly inside `SEPOS`; regardless, `TXM_SEP_SECURE_CHANNEL` is structurally unsupported by `22H390` `SEPOS` + `iBoot-11881`, and the kernel/ISA blockers already prevent iOS 27 `xnu-13432` from booting on A12.

---

## 5. Final Verdict & Reusability Assessment

### 5.1 Engineering Verdict: **BLOCKED**

A **full low-level port** of iOS 27 onto iPhone XS Max (`iPhone11,6` / `d331pap` / `T8020`) is **not feasible**:
1. **Silicon impossibility without emulation/recompilation:** iOS 27 `SPTM`, `TXM`, and `xnu-13432` binaries directly depend on **GXF (`GL2`/`GL1`, `GENTER`/`GEXIT`, `at_as1elx`), SPRR (`S3_6_C15_C1_*`), and AMX (`0x002010xx`, `S3_4_C15_C1_3/4`)**, none of which exist in `T8020` (`ARMv8.3-A` + `APRR` + `PPL`) hardware. Bypassing this cannot be done by semantic binary patching—it would require either replacing `SPTM` with a bare-metal hypervisor/trap-and-emulate layer at `EL2` *(never mind that `T8020` `iBoot-11881` drops directly to `EL1` after `KTRR`/`APRR` setup and trapping 174 `GENTER` + 163 `AMX` + every `SPRR` access is architecturally prohibitive)* or recompiling XNU from closed-source Apple code (`arm64` `T8020` `APRR`/`PPL`) which is unavailable publicly.
2. **Closed-source driver vacuum:** iOS 27 `kernelcache.release.iphone12` and `kernelcache.release.iphone12b` contain **zero** `T8020` core SoC kexts (`PMGR`, `USB` EHCI/OHCI/OTG, `AGXG11P`, `MobileDispH11P`, `PCIe`, `PMPFirmware`, `MCA2-T8020`, `ICE18` baseband).
3. **Closed SEP/BootROM root of trust:** A12's `SEPROM` enforces SoC-bound `GID` wrapping and personalized `IM4M` signatures; no iOS 27 `SEPOS` exists or can be decrypted/authenticated on `0x8020` hardware.

### 5.2 Reusability Matrix: What Can vs. Cannot Be Reused on A12

| Component / Layer | Reusable for iOS 27 on A12? | Technical Assessment |
| --- | --- | --- |
| `mBoot-20457.*` (`iBSS`/`iBEC`) | **No** | Targets `T8030` `usb-drd`, `pmgr1,t8030`, SPTM/TXM handoff, and `0x8030` signing |
| `sptm.t8030.release` & `txm.iphoneos.release` | **No** | Hard-coded for `GXF` (`GL2`/`GL1`), `SPRR`, `at_as1elx`; traps immediately on `T8020` |
| `xnu-13432.*` (`kernelcache.release.iphone12` / `12b`) | **No** | Built only for `SPTM` (`__DATA_SPTM`, `174+` `GENTER` stubs), `SPRR`, `AMX`, and `T8030` SoC drivers (`0` `T8020` SoC kexts) |
| `t8030pmp.im4p`, `sep-firmware.n104`/`d421`/`d431` | **No** | Incompatible `T8030` PMP firmware and SEP GID/SEPROM personalization |
| `DeviceTree.n104ap` / `d421ap` / `d431ap` | **No** | Wrong SoC MMIO (`usb-drd`, `pmgr1,t8030`, `disp0,t8030`, `apcie,t8030`, `t8030` clocks/pins) |
| **Liter8 Host Architecture & Native `22H390` A12 Stack** | **Yes (Existing Target)** | Liter8's `usbliter8` pwn DFU, `GuardedPatchApplier`, semantic resolvers (`KernelPPLTrustCacheResolver`, `KernelSEPA12Variant`, `IBSS*`, `DeviceTreePatcher`), SSHRD provisioning, and rootless userland (`lhook`/hooks/bootstrap) already run natively on **`22H390` (iOS 18.7.12)** with `d331pap`'s actual `T8020` PPL kernel, `iBoot-11881`, and signed `22H390` SEP/boot-chain |
| *Out-of-scope note (Userspace/Dyld Hybridization)* | *Separate research question* | Running newer iOS userspace frameworks/apps on top of A12's native `22H390` kernel (`xnu-11417`) is a distinct userspace compatibility/shim problem (`dyld`/syscall/AMFI/cryptex compatibility) rather than a full low-level OS port and faces major kernel-syscall/API surface gaps without kernel backports. |

---

## 6. Explicitly Unverified Items (Honesty Ledger)

The following items could not be empirically tested without decrypted proprietary Apple binaries or on-device hardware execution, and are therefore recorded as **unverified**:
1. Exact internal `SEPOS` microkernel / applet (`sks`, `xarm`, `scrd`, `sbio`, `sse`) IPC version floor and wire-format differences between `22H390` `sep-firmware.d331p.RELEASE.im4p` and `24A446` `sep-firmware.n104.RELEASE.im4p` (both binaries are AES-encrypted with device-class SEP `GID` KBAGs).
2. Exact silicon register readback of `ID_AA64PFR1_EL1` and `ID_AA64ISAR1_EL1` on physical `T8020` (`d331pap`) vs `T8030` (`n104ap`) cores (specifically whether `T8030` implements `FEAT_BTI` in `ID_AA64PFR1_EL1.BT` or treats `bti c` as `HINT` while enforcing `ARMv8.4` / `SPRR` / `GXF` / `AMX`).
3. Internal runtime control-flow of `0xd4e00000` (whether the runtime-gated branch in `24A446` KC `0x39d7b88` targets Apple's internal hypervisor/virtualization environment when non-zero; never reachable as a fallback to `T8020` `PPL`, which does not exist in `xnu-13432`).
