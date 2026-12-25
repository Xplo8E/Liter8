# iOS 27.2.1 (`24B156`) Port to iPhone XS Max (`iPhone11,6` / `d331pap`, A12 `T8020`) — Architecture & Implementation Plan

**Status:** Design & Host-Verified Implementation Plan (All hardware boot/runtime stages remain **UNVERIFIED** on device)  
**Target Hardware:** iPhone XS Max (`iPhone11,6`, board `d331pap`, `BoardID 0x1A`, `ChipID 0x8020` / Apple A12 Bionic `T8020`)  
**Boot-Chain / Kernel / SEP Base:** iOS 18.7.12 (`22H390`, `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020`, `iBoot-11881.140.96.700.4`, PPL without TXM/SPTM, hardware `SEPOS`)  
**Userland Donor Source:** iPhone 11 Pro Max (`iPhone12,5`, board `d431ap`, 6.5" 2688×1242 OLED) — **iOS 27.2.1 (`24B156`)**  
**Research Evidence:**
- [IOS27_A12_PRIOR_ART.md](../research/IOS27_A12_PRIOR_ART.md)
- [IOS27_A12_FULL_PORT_FEASIBILITY.md](../research/IOS27_A12_FULL_PORT_FEASIBILITY.md)
- [IOS27_A12_KERNEL_USERLAND_GAPS.md](../research/IOS27_A12_KERNEL_USERLAND_GAPS.md)
- [IOS27_A12_SEP_GFX_JB_COMPAT.md](../research/IOS27_A12_SEP_GFX_JB_COMPAT.md)

---

## 1. Architectural Decision

### Option A: Full Port (iOS 27 `mBoot` + `SPTM` + `TXM` + `xnu-13432` + `SEPOS` on A12 `T8020`) — **REJECTED (Architecturally Blocked)**

Binary and silicon analysis in [IOS27_A12_FULL_PORT_FEASIBILITY.md](../research/IOS27_A12_FULL_PORT_FEASIBILITY.md) proves a full low-level port is infeasible across four independent layers:
1. **Silicon ISA & Security Registers:** iOS 27 A13 kernelcaches (`24A446`, `24B156`/`24C69`) and `sptm.t8030.release` unconditionally execute hardware **GXF (`GL0`/`GL1`/`GL2`, `174–175` `GENTER`/`0xd4e00000` stubs)**, **SPRR (`47` `S3_6_C15_C1/C3_*` ops)**, and **AMX (`163` insns + `23` sysregs)**, with `0` APRR ops. A12 `T8020` (ARMv8.3-A) has **APRR + PPL** and zero GXF/SPRR/AMX silicon support.
2. **Incompatible Boot Chain:** `22H390` `iBoot-11881` uses `StaticTrustCache` with no `SPTM`/`TXM`/`PMP` handoff; iOS 27 `mBoot-20457` initializes `T8030` `usb-drd`/clocks and requires `SPTM`/`TXM` objects and 8 new `/chosen` properties.
3. **Zero `T8020` SoC Drivers:** All 243 `LC_FILESET_ENTRY` kexts in iOS 27 A13 kernelcaches contain **zero** `T8020` core SoC drivers (`PMGR`, `CLPCv3`, `PPM`, `PCIe`, `USB`, `AGXG11P`, `AppleMobileDispH11P`, `ICE18` baseband).
4. **SEPROM Isolation:** A12's independent `SEPROM` enforces SoC-specific SEP `GID` AES keys and Apple does not sign iOS 27 `SEPOS` for `ChipID 0x8020`.

### Option B: Hybrid Port (`24B156` `d431ap` Userland on `22H390` `d331pap` A12 Kernel + Hardware SEPOS) — **SELECTED**

Run the **iOS 27.2.1 (`24B156`, `iPhone12,5` / `d431ap`) userland** (rootfs `OS.dmg`, `Cryptex1,SystemOS` dyld shared cache, `Cryptex1,AppOS`, frameworks, daemons, SpringBoard) on top of the **hardware-validated iOS 18.7.12 (`22H390`, `iPhone11,6` / `d331pap`) A12 `T8020` bootchain, patched XNU `11417` kernel, `StaticTrustCache`, `ICE18` baseband, and live hardware `SEPOS` (`--with-sep`)**.

Why `iPhone12,5` (`d431ap`) `27.2.1` (`24B156`) is the optimal donor:
- Exact display-class and form-factor match to `iPhone11,6` (`d331pap`): 6.5" Super Retina OLED (`2688×1242`, `@3x`).
- Already profiled in `DeviceWorkflowRegistry` (`iphone12,5-d431ap-24B156`, [IPSWManifest.swift](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L889-L907)) with measured exact-build guards (`launchdSHA256: 0776cff2…`, `launchdCacheSHA256: 6f354c7a…`, `732` daemons, `64` Setup controllers).
- Local IPSW is present on disk at `/Users/tretrauit/Documents/code/firmware-research/24B156/iPhone12,3,iPhone12,5_27.2.1_24B156_Restore.ipsw` alongside `/Users/tretrauit/Documents/code/firmware-research/22H390/`.

---

## 2. Critical Compatibility Gaps & Mitigations

| # | Gap / Subsystem | Root Cause (Verified) | Mitigation Layer | Risk / Validation State |
|---|---|---|---|---|
| 1 | **Single-IPSW Identity Coupling** | `DeviceWorkflowProfile`, `FirmwareWorkflowContext`, `rootfs.py`, `device_provision.py` assume `bootBuild == userlandBuild`. | **Swift (`HybridWorkflowProfile`) + `FirmwareWorkflowContext`** decoupling `bootProfile` (`22H390`) from `userlandProfile` (`24B156`). | Host-verifiable (Swift + Python tests). |
| 2 | **Seatbelt / `Sandbox.kext` Op-Table Shift** | `22H390` defines 198 Seatbelt ops; iOS 27 defines 209 ops with 13 alphabetical insertions starting at index 2, shifting every op ID `>= 2`. | **Swift (`KernelHybridSandboxResolver` + `kernel-boot-hybrid-sep`)**: semantically discovers `mac_policy_conf` → `mpc_ops` and neutralizes Seatbelt enforcement for hybrid bring-up without mutating stock `boot-sep` / `boot-jit` plans. | Resolver-verifiable on real `22H390` kernelcache; hardware boot **unverified**. |
| 3 | **PID 1 `/sbin/launchd` Fatal Sysctls** | iOS 27 `/sbin/launchd` aborts PID 1 via `_abort_with_reason(7, 1, ...)` if `sysctlbyname("hw.jetsam_properties_product_type")` or `"hw.mempath"` returns `ENOENT` on `22H390`. | **Device (`device/hybrid27fix/l8hybrid27.c`)**: PPL-safe `DYLD_INTERPOSE` shim, marker-gated by `/private/var/jb/.liter8-hybrid27`, synthesizing missing sysctls on `ENOENT` only + `JetsamProperties` plist alias (`D331pAP` ↔ `D431AP`). | Host-testable (`--host-test-only`); hardware PID 1 boot **unverified**. |
| 4 | **`Cryptex1` & `dyld_shared_cache` Staging** | `OS.dmg` has no `dyld_shared_cache`; Apple TSS refuses iOS 27 digests for `ChipID 0x8020`; iOS 27 DSC may exceed 6 GiB `SHARED_REGION_SIZE_ARM64`. | **Python (`scripts/hybrid_rootfs.py`)**: Two-phase restore (`22H390` baseline restore → SSHRD transplant of decrypted `24B156` rootfs + unpacked `Cryptex1,SystemOS`/`AppOS` into Preboot, omitting `cryptex1` canary). Shared-region expansion kernel patch tracked as Milestone M2. | Host-verifiable staging/guards; on-device `dyld` mount **unverified**. |
| 5 | **Live SEP (`--with-sep`) `aks_unlock_bag` Drift** | iOS 26.6+/27 userland passes `scalarInputCount == 5` to `AppleKeyStore` `aks_unlock_bag` vs `3`/`4` on `xnu-11417`, returning `kIOReturnBadArgument`. | **Device (`l8hybrid27.c`)**: Scoped `IOConnectCallMethod` / `IOConnectCallScalarMethod` interposer retrying `inputCnt == 5` → `4` on `kIOReturnBadArgument` when marker-enabled, layered atop Liter8's existing `l8ctkd`/`l8sepbag`/`l8keychain`/`l8act`/`l8icloud`/`l8cdp`. | Host-testable; hardware SEPOS/iCloud/activation **unverified**. |
| 6 | **AGX G11P / Metal / `IOMFB::SwapEnd` (Top Hardware Risk)** | iOS 27 dropped A12 (`AGXMetalG11` / `AGXMetalA12.bundle` absent in `24B156`); `IOMFB::SwapEnd` struct grew across iOS 18 → 27; `xnu-11417` runs `AGXAcceleratorG11P`. | **Python (`scripts/hybrid_rootfs.py`)**: Deterministic `22H390` A12 donor overlay manifest (`AGXMetalG11*` / `MTLCompiler` / `JetsamProperties`) with SHA-256 verification. Full `IOGPU`/`IOMFB::SwapEnd`/`.metallib` AIR downgrade remains **HIGH-RISK / UNVERIFIED** and requires iterative serial-console / SSH bring-up. | Host-verifiable overlay planner; GPU/SpringBoard rendering **BLOCKED / UNVERIFIED** until hardware bring-up. |
| 7 | **`mach_msg2` Policy Bitfield Shift, 9 BSD Syscalls, MIG 4815/4822–4829, & PPL `MSHookFunction`** | `MACH64_POLICY_*` shifted (`<< 48` → `<< 32`), 9 new BSD syscalls (`148,149,164,214,215,246,247,249,352`), Mach trap 63, MIG `4815`/`4822–4829`; `22H390` lacks `kernel-codesign-invalid` (`MSHookFunction` faults under PPL). | **Device (`l8hybrid27.c`)** provides PPL-safe userland shims where possible (e.g., `pipe2`/`dup3`/`getumask` compat helpers), while `lhook` + ObjC hooks + `DYLD_INTERPOSE` remain PPL-safe. Kernel-level `mach_msg2` bitfield translation, shared-region expansion, and `xnu-11417` `kernel-codesign-invalid` are tracked as Milestone M2 kernel bring-up tasks. | **UNVERIFIED** on hardware; requires serial/SSH boot panic triage. |

---

## 3. Component Design & Ownership Boundaries (`AGENTS.md`)

Strictly honoring Liter8's ownership boundaries:

1. **Swift Decides (`Sources/Liter8Core/` & `Sources/Liter8CLI/`):**
   - `Sources/Liter8Core/Firmware/HybridWorkflowProfile.swift`:
     - Defines `HybridWorkflowProfile` and `HybridWorkflowRegistry` with the curated `.experimental` profile `iphone11,6-d331pap-22H390+24B156` pairing `bootProfileID: "iphone11,6-d331pap-22H390"` with `userlandProfileID: "iphone12,5-d431ap-24B156"`.
     - Enforces fail-closed lookup: refuses any hybrid pairing without `includeExperimental: true`, refuses mismatched `bootProfile` / `userlandProfile` identities, and exposes explicit dual guards (bootchain TSS/iBoot/kernel from `22H390`; rootfs `launchd`/`launchdCache`/Setup guards from `24B156` `d431ap`).
   - `Sources/Liter8Core/Firmware/FirmwareWorkflowContext.swift`:
     - Adds an optional `hybridUserland: HybridUserlandContext?` property (omitted / `nil` for all standard single-IPSW workflows so existing JSON consumers and tests stay 100% compatible).
   - `Sources/Liter8Core/Resolvers/Kernel/KernelHybridSandboxResolver.swift` & `KernelPlanResolvers.swift`:
     - Adds `KernelHybridSandboxResolver` (`kernel-hybrid-sandbox`) using semantic `mac_policy_conf` (`"Sandbox"` + `"Seatbelt sandbox policy"`) → `mpc_ops` discovery (zero hardcoded offsets, BTI-safe `ARM64.stubStart`, PACIBSP entry verification) to neutralize Seatbelt policy hooks that break under the 198-vs-209 op-table re-indexing.
     - Composes an opt-in `KernelBootHybridSEPResolver` (`kernel-boot-hybrid-sep`) combining `boot-sep` with `KernelHybridSandboxResolver` without altering `KernelBootResolver`, `KernelBootCompatibilityResolver`, `KernelBootJITResolver`, or `KernelBootWithSEPResolver`.
   - `Sources/Liter8CLI/`:
     - Exposes `resolve kernel hybrid-sandbox` / `resolve kernel boot-hybrid-sep` and `liter8 hybrid-profiles` (read-only listing of registered hybrid profiles and their validation/risk states).

2. **Python Orchestrates (`scripts/hybrid_rootfs.py`):**
   - Build-independent, stdlib-only orchestration for hybrid rootfs validation, Cryptex1 Preboot staging layout planning/verification (with strict path-containment and symlink/traversal rejection), and `22H390` A12 donor overlay manifest generation (`hybrid-overlay-manifest.json` with SHA-256 digests and `--check` dry-run mode).
   - Never hardcodes offsets or device-class trees; consumes Swift-validated profile guards and manifest paths.

3. **Device Shims (`device/hybrid27fix/`):**
   - `device/hybrid27fix/l8hybrid27.c`: Pure-C, PPL-safe (`DYLD_INTERPOSE`, zero code-page patching) compatibility library, strictly gated by `/private/var/jb/.liter8-hybrid27`:
     - Absent/unreadable marker → 100% stock pass-through.
     - Active marker → `sysctlbyname` synthesis for `hw.jetsam_properties_product_type` & `hw.mempath` on `ENOENT` only; scoped `IOConnectCallMethod` / `IOConnectCallScalarMethod` `aks_unlock_bag` `5 → 4` retry on `kIOReturnBadArgument`; optional `pipe2`/`dup3` compat helpers.
   - `device/hybrid27fix/build.sh`: Supports `--host-test-only` (matching `device/localauthfix/build.sh`) and `arm64e` iOS cross-compilation with `ldid` signing.

---

## 4. Milestones & Verification Gates

- **M1 (Current Phase 3 — Host-Verified Foundation):**
  - Dual-identity `HybridWorkflowProfile` + `FirmwareWorkflowContext` + CLI inspection (`swift test` clean).
  - Semantic `KernelHybridSandboxResolver` + `kernel-boot-hybrid-sep` verified on synthetic tests AND real `22H390` kernelcache (`GuardedPatchApplier` idempotent, zero overlap, zero drift to existing `boot-jit`/`boot-sep` fixtures).
  - `scripts/hybrid_rootfs.py` + `Tests/hybrid-rootfs-tests.py` passing (guard validation, traversal rejection, Cryptex1 Preboot layout, overlay manifest `--check`).
  - `device/hybrid27fix/` + `Tests/l8hybrid27-tests.py` passing (`--host-test-only`, marker-off pass-through + marker-on shim behavior).
- **M2 (Hardware Bring-Up — Serial Console / SSH First Boot, Operator-Only):**
  - Measure `24B156` `d431ap` `dyld_shared_cache` size vs `22H390` `SHARED_REGION_SIZE_ARM64`; add semantic shared-region expansion & `mach_msg2` policy-bit translation kernel caves in `Liter8Core/Resolvers/Kernel/` if triggered on first boot.
  - Perform operator-approved `22H390` baseline restore → SSHRD transplant of `24B156` rootfs + Cryptexes + `l8hybrid27.dylib` → tethered `--serial` boot to Dropbear SSH.
- **M3 (Graphics, Live SEP, & Jailbreak Bring-Up — Operator-Only):**
  - Triage `AGXMetalG11` donor overlay, `.metallib` AIR compatibility, and `IOMFB::SwapEnd` struct bridging to reach iOS 27 `SpringBoard`.
  - Validate `--with-sep` (`l8ctkd`, `l8sepbag`, `l8hybrid27` `aks_unlock_bag`, `albert` activation, iCloud) and Procursus/Sileo/ElleKit (ObjC + `DYLD_INTERPOSE`) on device, recording all observations in `docs/runs/`.

---

## 5. Hardware Safety Boundary

- No agent may execute `fw restore-cfw`, `fw boot`, `fw boot-rd`, `fw provision`, or any USB/DFU command without explicit operator approval.
- All hybrid profiles remain `.experimental` and opt-in; default `iPhone 11` (iOS 27) and `iPhone XS Max` (`22H390`) workflows remain strictly unchanged.
