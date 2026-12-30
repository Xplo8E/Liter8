# iPhone XS Max hybrid iOS 27.2.1 bring-up runbook (`iPhone11,6` / `d331pap`)

> [!CAUTION]
> **OPERATOR ONLY. No agent runs any hardware step in this document.**
> Every device-facing command below reaches a live phone, wipes it, modifies
> Preboot/System/Data volumes, or sends an unsigned/hybrid boot chain from pwn
> DFU. Under [`AGENTS.md`](../../AGENTS.md), no agent may execute
> `fw restore-cfw`, `fw boot`, `fw boot-rd`, `fw bootstrap`,
> `fw prepare-rootfs`, `fw provision`, `fw finalize`, `fw setup-*`,
> `fw userspace-reboot`, `idevicerestore`, `irecovery`, `usbliter8ctl`, or any
> USB/SSHRD/SSH transport without explicit operator approval for the exact
> device, build, work directory, action, and expected data loss.

This is an **operator-only bring-up runbook, NOT the run record**. The first
recorded normal boot of the hybrid pairing is in
[`IOS_27_2_24B156_D331PAP_HYBRID_XS_MAX.md`](IOS_27_2_24B156_D331PAP_HYBRID_XS_MAX.md).
That record covers the boot, not every hardware step below (PID 1 `/sbin/launchd`,
Preboot Cryptex mapping, `AGXMetalG11` / `IOMFB` graphics, live `--with-sep`,
and Procursus/Irisin/Sileo/ElleKit runtime in both rootless and
`--jb-mode roothide` layouts). [`IOS_27_BETA4_IPHONE11.md`](IOS_27_BETA4_IPHONE11.md)
is an example of a completed run record, and
[`IPHONE11_6_22H390_RUNBOOK.md`](IPHONE11_6_22H390_RUNBOOK.md) is the base
homogeneous `22H390` runbook.

Never print, commit, or record ECIDs, APNonces, SepNonces, serial numbers,
APTickets/SHSH blobs, TSS requests/responses, pairing keys, or device
credentials in logs or run reports.

- **Target hardware:** `iPhone11,6` (`d331pap`, `BoardID 0x1A`, `ChipID 0x8020`, Apple A12 Bionic `T8020`, 6.5" Summit OLED)
- **Boot / kernel / SEP base:** iOS `18.7.12` (`22H390`), `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020` (PPL-only, no SPTM/TXM), `iBoot-11881.140.96.700.4`, hardware `SEPOS`, profile `iphone11,6-d331pap-22H390` (`.reviewed`)
- **Userland donor:** iOS `27.2.1` (`24B156`), `iPhone12,5` (`d431ap`, `ChipID 0x8030`, `BoardID 0x02`, 6.5" 2688×1242 OLED), profile `iphone12,5-d431ap-24B156` (`.experimental` standalone)
- **Curated hybrid profile:** `iphone11,6-d331pap-22H390+24B156` in [`HybridWorkflowRegistry`](../../Sources/Liter8Core/Firmware/HybridWorkflowProfile.swift#L41-L67) (`.reviewed`, kernel plan `boot-hybrid-sep`; `--experimental` no longer required, `--board d331pap` still required on multi-board IPSWs)
- **Background design & gap notes:**
  [`IOS27_A12_PORT_PLAN.md`](../plans/IOS27_A12_PORT_PLAN.md),
  [`IOS27_A12_KERNEL_USERLAND_GAPS.md`](../research/IOS27_A12_KERNEL_USERLAND_GAPS.md),
  [`IOS27_A12_SEP_GFX_JB_COMPAT.md`](../research/IOS27_A12_SEP_GFX_JB_COMPAT.md),
  [`IOS27_ROOTHIDE_IRISIN_PLAN.md`](../plans/IOS27_ROOTHIDE_IRISIN_PLAN.md),
  [`IRISIN_PACKAGE_MANAGER.md`](../research/IRISIN_PACKAGE_MANAGER.md),
  [`ROOTHIDE_MODE.md`](../ROOTHIDE_MODE.md),
  [`device/hybrid27fix/README.md`](../../device/hybrid27fix/README.md)

---

## Preconditions & exact inputs

1. **Host toolchain:** macOS 14+, Swift 6, `make setup` and `make release`
   complete, `.build/release/liter8 preflight` clean (`7zz`, `idevicerestore`,
   `irecovery`, `usbliter8ctl`, `ipsw`, `aea`, `ldid`, `hdiutil`), plus
   `iproxy`/`ssh`/`scp` and an iPhoneOS SDK (`xcrun --sdk iphoneos` or
   `LITER8_IOS_SDK`) for building `device/hybrid27fix/l8hybrid27.dylib`.
2. **Device & transport:**
   - Connected `iPhone11,6` (`d331pap`, `BoardID 0x1A`, `ChipID 0x8020` A12 `T8020`).
   - RP2350 / `usbliter8` pwned DFU tether for `restore-cfw`, `boot-rd`, and `boot`.
   - **Serial UART cable (strongly recommended for Milestone M2 first boot):**
     `--serial` routes kernel console output to UART (`serial=3`) and blanks the
     on-screen verbose log. Early `vm_shared_region`, `mach_msg2`, PID 1
     `launchd`, or `Sandbox` failures occur before Dropbear SSH starts and are
     otherwise invisible on a black OLED panel.
   - Open Apple signing window (`https://gs.apple.com/TSS/controller?action=2`
     reachable) for baseline `22H390` erase restore (if starting fresh),
     `fw boot-rd`, and `fw boot --fresh-ticket`.
3. **Exact IPSW inputs (verified intact before starting):**
   - **Boot/Kernel/SEP base:** `iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw`
     (`8,848,398,345` B). Multi-board archive: always pass `--board d331pap --experimental`.
   - **Userland donor:** `iPhone12,3,iPhone12,5_27.2.1_24B156_Restore.ipsw`
     (`iPhone12,5` / `d431ap`, 6.5" 2688×1242 OLED). Verify archive completeness
     with `unzip -tq` before use (`IOS27_A12_KERNEL_USERLAND_GAPS.md` recorded an
     incomplete download at audit time). Multi-board archive: always pass
     `--board d431ap --experimental`.
4. **Dedicated, isolated `--work-dir`:**
   - Use a dedicated hybrid work directory (for example `work-d331pap-hybrid27`)
     and a separate donor extraction directory (for example `work-d431ap-24B156`),
     **never** reusing or overwriting a working homogeneous `22H390` work
     directory (`work-d331pap-22H390`) or `d331ap` directory. `prepare_cfw`,
     `rootfs.json`, and `Ramdisk/liter8-boot.json` bind strictly to one
     profile/work directory.

---

## Current implementation status (Host-Verified M1 + M2 + M3 Foundation)

As verified in current source (`main`):

- **Implemented & host-verified today:**
  - Curated dual-IPSW profile `iphone11,6-d331pap-22H390+24B156` in
    [`HybridWorkflowProfile.swift`](../../Sources/Liter8Core/Firmware/HybridWorkflowProfile.swift),
    `FirmwareWorkflowContext.loadHybrid(...)`, and CLI command
    `.build/release/liter8 hybrid-profiles`.
  - Semantic kernel resolvers wired into `boot-hybrid-sep` (**`2,396` disjoint records** on `22H390`, covering sandbox, shared-region `0x200000000`, `mach_msg2`, `posix_spawn`, `priv_grant`, `sysctl`, `mach_port_guard`, `HIDEvent`, `IOGPU`, `IOMFB`, `IOSurface` + `IOSurfaceShared` `alloc`/`map` stride + `IOSurface` transaction/fence traps, `CoreCapture`, `Skywalk` schema/metadata/sysctls/pbufpool, `AKS` 14-selector zero-trailing-scalar passthrough, `BatteryPack` + `BatteryData.VirtualTemperature`, `WorkloopFlag`, `DevMotion` HID report padding, `WakeGesture`, `DeveloperMode`, `FairPlayCreate` + `FairPlayAOCPQuery`, `PPM` selector-12 `admissionCheckOfValuePPM`, `VMFlags`, and `Haptics` `AHSFirmwareReadyNotifier`), wired into `fw get-boot --with-sep --hybrid-ios27` alongside the `normal-hybrid-sep` DeviceTree (`/product/unique-model = D331pAP`).
  - Host hybrid validation, Cryptex1 Preboot staging (`dsc-a12-va-mask` + baseband boot strategy), and one-shot `prepare-bundle` in
    [`scripts/hybrid_rootfs.py`](../../scripts/hybrid_rootfs.py) (staging A12 `AGXMetalA12` DSC reconstruction, `MTLCompiler`, `JetsamProperties`, `wirelessOverlay`, `AppleVideoEncoder.bundle` + `AppleMCTF.bundle`, `--board-assets D331p` including full `DisparityV3.bundle` + `UB.bundle`, and semantic A12 `VirtualAudio` restoration across all 9 product factories via `hybrid_virtualaudio_fix.py`), plus SSHRD
    transplant / `--check` / `--rollback` automation in
    [`device/sshrd_hybrid_transplant.sh`](../../device/sshrd_hybrid_transplant.sh) (which also cleanly arms `<jbroot>/.liter8-localauth` for iOS 27 domestic passcode when `l8localauth.dylib` is installed and no stale `com.liter8.passcode.db` exists),
    [`scripts/device_hybrid_provision.py`](../../scripts/device_hybrid_provision.py),
    and `fw hybrid-provision --hybrid-bundle <dir> [--jb-mode <rootless|roothide>] [--pkg-manager <sileo|irisin|both>]` (`--experimental` is no longer required for `.reviewed` hybrid profile `iphone11,6-d331pap-22H390+24B156`):
    - Default `--jb-mode rootless` arms `/mnt2/jb/.liter8-hybrid27`; opt-in `--jb-mode roothide` discovers the unique XOR-validated `.jbroot-<16HEX>` under `/mnt2/containers/Bundle/Application/` (failing closed on `/mnt2/jb` conflicts, symlinks, invalid checksums, or zero/multiple roots) and arms `<jbroot>/.liter8-hybrid27` with zero `/mnt2/jb` leaks.
    - `--rollback` disarms both System (`/mnt1/usr/lib/.liter8-hybrid27-pid1`) and `<jbroot>/.liter8-hybrid27` markers.
  - Selectable package manager (`--pkg-manager <sileo|irisin|both>`) wired into `fw bootstrap`, `fw provision`, `fw hybrid-provision`, and `fw finalize` (`PackageManager.swift`): defaults to `irisin` (`Lakr233/Irisin` `v5.1.11`) on iOS 27 and hybrid iOS 27 (`24B156` on `22H390`), and `sileo` on homogeneous iOS 18 (`22H390`).
  - Marker-gated, PPL-safe compatibility interposers:
    - [`device/hybrid27fix/l8hybrid27.c`](../../device/hybrid27fix/l8hybrid27.c)
      (`4` interposers: `sysctlbyname`, `IOConnectCallMethod`,
      `IOConnectCallScalarMethod`, `IOConnectCallStructMethod` — covering
      `hw.jetsam_properties_product_type`, `hw.mempath`, `AppleKeyStore`
      `aks_unlock_bag` `5 -> 4 -> 3`, and binary-verified
      `IOMobileFramebuffer::_kern_SwapEnd` `0x6e0 -> 0x514` field translation),
      resolving `<jbroot>/.liter8-hybrid27` and `<jbroot>/.liter8-hybrid27-product`
      dynamically via [`device/common/l8_jbroot.h`](../../device/common/l8_jbroot.h)
      (pure C, PPL-safe, zero ObjC/CF/Foundation linkage, zero `/var/jb` leaks in
      RootHide mode) alongside `/usr/lib/.liter8-hybrid27-pid1`.
    - [`device/launchdhook/lhook.c`](../../device/launchdhook/lhook.c)
      System-volume PID 1 marker (`/usr/lib/.liter8-hybrid27-pid1`) `sysctlbyname`
      interposer and `hybrid27_should_inject(const char *jbroot)` resolving
      `<jbroot>/.liter8-hybrid27` dynamically via `l8_jbroot.h` (zero `/var/jb`
      leaks in RootHide mode), solving `24B156` `/sbin/launchd`'s `48`-byte
      Mach-O header slack and pre-`/private/var`-mount Jetsam boot ordering.
- **Hardware-unverified (Operator Bring-Up Required):**
  - First tethered boot to SSH, `IOMFB::SwapEnd` + `AGXMetalA12` SpringBoard
    rendering, live `--with-sep` activation/iCloud, on-device **RootHide hybrid
    iOS 27 (`--jb-mode roothide`)**, **Irisin `v5.1.11`** execution (`Applications/irisin.app`,
    Mach XPC `wiki.qaq.irisind`), and Procursus/Sileo/ElleKit
    on the physical `iPhone11,6` (`d331pap`).

---

## Step-by-step host preparation & two-phase bring-up

### Phase A — Host-only preparation (reversible, zero device contact)

1. **Preflight and build release CLI:**

   ```sh
   make release
   .build/release/liter8 preflight
   ```

   Confirm `.build/release/liter8 preflight` exits `0` with all required host
   tools resolved.

2. **Verify hybrid profile & kernel resolver readiness:**

   - Inspect the registered pairing `iphone11,6-d331pap-22H390+24B156` in
     [`Sources/Liter8Core/Firmware/HybridWorkflowProfile.swift`](../../Sources/Liter8Core/Firmware/HybridWorkflowProfile.swift)
     and run host unit verification (`swift test --filter HybridWorkflowProfileTests`
     and `swift test --filter KernelHybridSandboxResolverTests`).
   - Run `.build/release/liter8 hybrid-profiles`
     to list registered hybrid profiles and unverified subsystems from the CLI.

3. **Extract both IPSWs into separate directories (`fw prepare`):**

   ```sh
   mkdir -p work-d331pap-hybrid27 work-d431ap-24B156

   # Boot/kernel/SEP base (22H390, d331pap)
   .build/release/liter8 fw prepare \
     --file /path/to/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore.ipsw \
     --work-dir work-d331pap-hybrid27 \
     --board d331pap --experimental

   # Userland donor (24B156, d431ap) — separate work directory
   .build/release/liter8 fw prepare \
     --file /path/to/iPhone12,3,iPhone12,5_27.2.1_24B156_Restore.ipsw \
     --work-dir work-d431ap-24B156 \
     --board d431ap --experimental
   ```

4. **Resolve the `22H390` hybrid kernel plan (read-only oracle check):**

   Using the extracted `22H390` kernelcache (`BuildManifest.plist`
   `RestoreKernelCache`/`KernelCache` path under `work-d331pap-hybrid27/...`):

   ```sh
   .build/release/liter8 resolve kernel boot-hybrid-sep \
     work-d331pap-hybrid27/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore/<kernelcache>
   ```

   Confirm `boot-hybrid-sep` resolves cleanly with zero collisions (including
   `kernel.hybrid-sandbox.eval-allow`, `kernel.hybrid-sandbox.skip-syscall-masks`,
   and `kernel.hybrid-shared-region.*`).

5. **Decrypt and mount `22H390` `OS.dmg` and `24B156` `OS.dmg` + `Cryptex1` images read-only on the host:**

   - Mount `22H390` `OS.dmg` read-only via `fw prepare-rootfs` (in a dedicated
     read-only staging dir or `ipsw fw aea` + `aea decrypt` + `hdiutil attach -readonly -nobrowse -owners off`)
     at `<22H390-rootfs-mount>`.
   - Using `24B156` `d431ap` `BuildManifest.plist` erase identity paths, decrypt
     and attach read-only:
     - `OS` -> `<24B156-rootfs-mount>`
     - `Cryptex1,SystemOS` -> `<24B156-cryptex-os-mount>`
     - `Cryptex1,AppOS` -> `<24B156-cryptex-app-mount>`
   - **Pre-boot DSC size check (mandatory):** Measure the `dyld_shared_cache_arm64e*`
     files inside `<24B156-cryptex-os-mount>/System/Library/Caches/com.apple.dyld`
     (`stage-cryptex` reports `primarySize` and `totalBytes`, and inspect the
     DSC header virtual address span + `maxSlide`). Compare against `22H390`
     `xnu-11417`'s `SHARED_REGION_SIZE_ARM64` (`6 GiB` / `0x180000000`). If the
     span exceeds `6 GiB`, expect a Phase C `vm_shared_region` boot failure
     until a semantic shared-region expansion patch is added for `xnu-11417`.
   - Also inspect `24B156` `<24B156-rootfs-mount>/sbin/launchd` header slack
     (`python3 device/launchdhook/patch_launchd.py <24B156-launchd>`) and check
     whether adding `/usr/lib/l8hybrid27.dylib` alongside `/usr/lib/lhook` fits
     PID 1's header (or whether `lhook` / target daemons must link/load it).

6. **Build and verify the complete hybrid bundle (`scripts/hybrid_rootfs.py prepare-bundle`):**

   Run `--check` first, then materialize the complete staging bundle (`preboot-stage` with `dsc-a12-va-mask`, `AGXMetalA12` DSC reconstruction, `MTLCompiler`, `JetsamProperties`, `wirelessOverlay`, `AppleVideoEncoder.bundle` + `AppleMCTF.bundle`, full `D331p` board assets including `DisparityV3.bundle` + `UB.bundle`, and semantically patched `24B156` `VirtualAudio` restoring A12 `ProductID 24/25` across all 9 factories):

   ```sh
   python3 scripts/hybrid_rootfs.py prepare-bundle \
     --boot-rootfs "<22H390-rootfs-mount>" \
     --boot-cryptex-os "<22H390-cryptex-os-mount>" \
     --userland-rootfs "<24B156-rootfs-mount>" \
     --cryptex-os "<24B156-cryptex-os-mount>" \
     --cryptex-app "<24B156-cryptex-app-mount>" \
     --staging-dir work-d331pap-hybrid27/hybrid-bundle \
     --board-assets D331p \
     --launchd-sha 0776cff26027264644dbf7a36049e8bc9c10fa296a787d1c62f174ccccaf40d3 \
     --launchd-cache-sha 6f354c7a3e47c45ac08b59c38b97193d1a261e05944f9bfa4ca406663dc7a0cf \
     --launchd-cache-daemons 732 \
     --setup-methods 64 \
     --patch-setup device/patch_setup.py \
     --product-version 27.2.1 \
     --build 24B156 \
     --liter8-bin .build/release/liter8 \
     --check

   python3 scripts/hybrid_rootfs.py prepare-bundle \
     --boot-rootfs "<22H390-rootfs-mount>" \
     --boot-cryptex-os "<22H390-cryptex-os-mount>" \
     --userland-rootfs "<24B156-rootfs-mount>" \
     --cryptex-os "<24B156-cryptex-os-mount>" \
     --cryptex-app "<24B156-cryptex-app-mount>" \
     --staging-dir work-d331pap-hybrid27/hybrid-bundle \
     --board-assets D331p \
     --launchd-sha 0776cff26027264644dbf7a36049e8bc9c10fa296a787d1c62f174ccccaf40d3 \
     --launchd-cache-sha 6f354c7a3e47c45ac08b59c38b97193d1a261e05944f9bfa4ca406663dc7a0cf \
     --launchd-cache-daemons 732 \
     --setup-methods 64 \
     --patch-setup device/patch_setup.py \
     --product-version 27.2.1 \
     --build 24B156 \
     --liter8-bin .build/release/liter8

   python3 scripts/hybrid_rootfs.py verify-bundle \
     --bundle work-d331pap-hybrid27/hybrid-bundle
   ```

   Inspect `work-d331pap-hybrid27/hybrid-bundle/hybrid-bundle.json` and
   `hybrid-overlay-manifest.json` (`agxBundles`, `mtlCompiler`, `jetsamProperties`,
   `wirelessOverlay`, `videoPlugins`, `boardAssets`, `virtualAudioFix`, `machoFix`).

7. **Build and host-test `device/hybrid27fix/l8hybrid27.dylib` (and `device/fetch_payloads.sh`):**

   ```sh
   bash device/hybrid27fix/build.sh --host-test-only
   python3 Tests/l8hybrid27-tests.py
   bash device/hybrid27fix/build.sh
   ```

   Verify output reports universal `arm64 arm64e`, install name
   `/usr/lib/l8hybrid27.dylib`, `Identifier=com.liter8.l8hybrid27`, ad-hoc
   signing (`flags=0x2(adhoc)`), and zero entitlements. (`device/fetch_payloads.sh`
   also builds `lhook.dylib`, `systemhook.dylib`, `lhookctl`, `l8roothide`,
   `l8files.dylib`, and `l8localauth.dylib`; `install_bootstrap.sh` and
   `finalize.sh` seed `RootHideConfig.plist` with `whitelistMode = true`, merge
   `launchdhook/lhook.deny`, and sync the locked `root` password in `master.passwd`
   so `su` works.)

8. **Build the normal-boot artifact set (`fw get-boot --hybrid-ios27`):**

   ```sh
   .build/release/liter8 fw get-boot \
     --work-dir work-d331pap-hybrid27 \
     --board d331pap --experimental \
     --with-sep --hybrid-ios27 --fresh-ticket
   ```

   This builds the `normal-hybrid-sep` DeviceTree (populating `/product/unique-model`),
   `iBSS.raw`, `iBEC.im4p`, `StaticTrustCache`, `SEP`, `GFX`, and the
   `boot-hybrid-sep`-patched `Ramdisk/Kernelcache.im4p` (`2,051` records),
   recording `"kernelPlan": "boot-hybrid-sep"` in
   `work-d331pap-hybrid27/Ramdisk/liter8-boot.json`.

---

### Phase B — Two-phase device bring-up (`22H390` baseline + SSHRD transplant)

> [!WARNING]
> **OPERATOR ONLY.** Every command in Phase B reaches a live `iPhone11,6` over
> USB/SSHRD. Never touch `Preboot` calibration files or `/private/var/hardware/FactoryData`.

1. **B1 — Baseline `22H390` restore (or start from an already-restored `22H390` phone):**

   - **Option 1 (Phone already on `22H390`):** Skip `make-cfw`/`restore-cfw` if the
     `iPhone11,6` is already cleanly restored to `22H390` with valid NAND
     layout, Baseband/SEPOS provisioning, and `/private/var/hardware/FactoryData`.
     Enter pwned DFU and jump directly to step B2.
   - **Option 2 (Fresh baseline `22H390` erase restore — WIPES THE PHONE):**
     Requires open `22H390` Apple TSS signing, pwned DFU, and uninterrupted USB:

     ```sh
     .build/release/liter8 fw make-cfw   --work-dir work-d331pap-hybrid27 --board d331pap --experimental --serial
     .build/release/liter8 fw verify-cfw --work-dir work-d331pap-hybrid27 --board d331pap --experimental
     .build/release/liter8 fw restore-cfw --work-dir work-d331pap-hybrid27 --board d331pap --experimental
     .build/release/liter8 fw capture-ticket --work-dir work-d331pap-hybrid27 --board d331pap --experimental
     ```

2. **B2 — Boot `22H390` SSHRD (from pwned DFU):**

   ```sh
   .build/release/liter8 fw get-rd  --work-dir work-d331pap-hybrid27 --board d331pap --experimental --serial
   .build/release/liter8 fw boot-rd --work-dir work-d331pap-hybrid27 --board d331pap --experimental --serial --irecovery /usr/local/bin/irecovery
   ```

   Start `iproxy 2222:22` (or use `tools/sshdev`) and verify you are inside
   `22H390` SSHRD (`md0 on /`), **never** hardcoding `/dev/disk1s*` partition
   numbers. Identify APFS volume devices dynamically by role using
   [`device/apfs_role.py`](../../device/apfs_role.py) (`System`, `Data`,
   `Preboot`).

3. **B3 — SSHRD transplant of `24B156` rootfs, `Cryptex1` Preboot, `22H390` donor overlay, and `l8hybrid27`:**

   Until Milestone M2 adds automated hybrid support to `device_provision.py` /
   `sshrd_provision.sh`, perform the transplant carefully against the mounted
   SSHRD volumes (`/mnt1` System rw, `/mnt2` Data rw, `/mnt6` Preboot rw):

   1. **Preserve hardware identity & Data calibration:** Back up or leave untouched
      `/mnt2/hardware/FactoryData` (if present) and all existing `Preboot`
      per-device calibration, UUID, SEP firmware (`sep-firmware.img4`), and
      baseband/FDR directories under `/mnt6`.
   2. **Transplant `24B156` (`d431ap`) rootfs onto System (`/mnt1`):**
      Replace the System volume contents from `<24B156-rootfs-mount>` (preserving
      permissions, symlinks, firmlinks, and `/System/Cryptexes/{OS,App}` ->
      `../../private/preboot/Cryptexes/{OS,App}` symlinks). Keep the volume
      unsealed (no SSV snapshot; `22H390` `KernelRestoreResolver` disables
      root-hash enforcement). Confirm `/mnt1/sbin/launchd` SHA-256 matches
      `0776cff26027264644dbf7a36049e8bc9c10fa296a787d1c62f174ccccaf40d3`.
   3. **Stage unpacked `Cryptex1` into `Preboot` (`/mnt6`):**
      Copy `work-d331pap-hybrid27/preboot-stage/Cryptexes/{OS,App}` into
      `/mnt6/Cryptexes/{OS,App}` (and confirm `/mnt1/System/Cryptexes/OS` and
      `/mnt1/System/Cryptexes/App` resolve cleanly to the staged directories).
      **Do NOT create any `cryptex1` canary file** in `/mnt6` or
      `/mnt6/Cryptexes` so `24B156` `dyld` skips `graftdmg` (`__cryptex1_sniff_fire`
      returns cleanly on `ENOENT`).
   4. **Apply `22H390` donor overlay from `hybrid-overlay-manifest.json`:**
      Copy the manifest's `AGXMetalG11*.bundle`, `MTLCompiler.framework`
      missing entries, and `JetsamProperties` plist(s) from `<22H390-rootfs-mount>`
      into `/mnt1` (plus alias/copy `com.apple.jetsamproperties.D431.plist` ↔
      `com.apple.jetsamproperties.D331p.plist` as recorded in the manifest's
      `jetsamProperties.aliases` if spoofing `D331p` vs `D431`). Verify
      every copied file's SHA-256 against `hybrid-overlay-manifest.json`.
   5. **Install Procursus bootstrap + Dropbear + System/Userland hooks (with `24B156` guards):**
      - Extract `device/bootstrap_1900.tar.zst` into `/mnt2/jb` for default rootless, or run `fw bootstrap --jb-mode roothide --experimental --board d331pap` (plus `fw provision --jb-mode roothide --pkg-manager <sileo|irisin|both>`) to stage the RootHide Procursus bootstrap inside `/mnt2/containers/Bundle/Application/.jbroot-<16HEX>` with the AppGroup `/var` split and zero `/mnt2/jb` symlinks (`--pkg-manager` defaults to `irisin` on hybrid iOS 27 / iOS 27, vs `sileo` on homogeneous `22H390`). Ensure the
        iOS 26/27-compatible `device/launchctl` is staged (Procursus `1:1.1.1`
        aborts on iOS 27 `libxpc`).
      - Install Dropbear, `/bin/sh`, `ls`, `cat`, `/usr/libexec/sftp-server`,
        `l8boot`, `l8reboot`, `pfwatch`, `sbextissue`, `personaalloc`,
        `jbboot.sh`, `/usr/lib/lhook`, `/usr/lib/systemhook.dylib`, and the
        `--with-sep` System shims (`l8keychain.dylib`, `l8trustd.dylib`,
        `l8coreauth.dylib`, `l8fdr.dylib`, `l8pair.dylib`, `l8remotepairing.dylib`).
      - Install `device/hybrid27fix/l8hybrid27.dylib` to
        `/mnt1/usr/lib/l8hybrid27.dylib` (`0755`, `root:wheel`).
      - Patch `24B156` `/mnt1/sbin/launchd` (keeping `/mnt1/sbin/launchd.bak`):
        add `LC_LOAD_WEAK_DYLIB /usr/lib/lhook` (and `/usr/lib/l8hybrid27.dylib`
        where header slack permits, or chain/weak-load `/usr/lib/l8hybrid27.dylib`
        into `/sbin/launchd`, `keybagd`, `ctkd`, and `securityd`), then run
        `resign_pagehashes.py`, `verify_diff.py`, and `codesign -v`.
      - Patch `24B156` `/mnt1/System/Library/xpc/launchd.plist` (`732` stock
        daemons -> `+3` jobs: `Dropbear`, `com.jbboot`, `com.liter8.ddi-services`),
        `/mnt1/Applications/Setup.app/Setup` (`64` controllers), ScreenTime
        overrides, and `userland_fixups.py` (`coreauthd`, `mobileactivationd`,
        `ctkd`, `lockdownd`, `remotepairingdeviced`, `CommCenter`) + `--with-sep`
        `TweakInject` payloads (`l8ctkd`, `l8act`, `l8icloud`, `l8cdp`, `l8sepbag`).
   6. **Arm the opt-in `l8hybrid27` marker (`fw hybrid-provision`, rootless or `--jb-mode roothide`):**
      Run `fw hybrid-provision` against the live SSHRD session (or arm the exact
      marker paths manually if staging step-by-step):

      ```sh
      # Rootless (default)
      .build/release/liter8 fw hybrid-provision \
        --work-dir work-d331pap-hybrid27 --board d331pap --experimental \
        --hybrid-bundle work-d331pap-hybrid27/hybrid-bundle [--check]

      # RootHide (opt-in, hardware-unverified; zero /var/jb leaks)
      .build/release/liter8 fw hybrid-provision \
        --work-dir work-d331pap-hybrid27 --board d331pap --experimental \
        --jb-mode roothide \
        --hybrid-bundle work-d331pap-hybrid27/hybrid-bundle [--check]
      ```

      - **Markers armed:** `/mnt1/usr/lib/.liter8-hybrid27-pid1` (System) plus
        `<jbroot>/.liter8-hybrid27` (`/mnt2/jb/.liter8-hybrid27` in rootless, or
        `/mnt2/containers/Bundle/Application/.jbroot-<16HEX>/.liter8-hybrid27` in
        RootHide) as root-owned regular files (`0644`, `uid 0`, never a symlink,
        no group/other write bits). Both `l8hybrid27.dylib` and `lhook` resolve
        `<jbroot>/.liter8-hybrid27` and `<jbroot>/.liter8-hybrid27-product`
        dynamically via `device/common/l8_jbroot.h` with zero `/var/jb` leaks in
        RootHide mode.
      - If matching a specific `JetsamProperties` token other than the default
        `"D431"`, write that bounded ASCII token (e.g., `D431` or `D331p`)
        into root-owned `0644` `<jbroot>/.liter8-hybrid27-product`. (`24B156`
        `/sbin/launchd` formats `com.apple.jetsamproperties.%s.plist` directly
        from this token, not from `hw.machine`.)
      - In `--jb-mode roothide`, `fw hybrid-provision` fails closed if `/mnt2/jb`
        exists, if `<jbroot>` is a symlink or fails the `jbrand` XOR checksum, or
        if zero or multiple `.jbroot-*` directories exist; `--rollback` disarms
        both System (`/mnt1/usr/lib/.liter8-hybrid27-pid1`) and `<jbroot>` markers.
   7. **Detach cleanly:** `sync` and unmount `/mnt1`, `/mnt2`, `/mnt6` cleanly
      before resetting to DFU.

---

### Phase C — First tethered `--serial` boot & triage checklist

1. **Enter pwned DFU and boot the hybrid normal-boot set with `--serial` + `--fresh-ticket`:**

   ```sh
   .build/release/liter8 fw boot \
     --work-dir work-d331pap-hybrid27 \
     --board d331pap --experimental \
     --fresh-ticket --serial \
     --irecovery /usr/local/bin/irecovery
   ```

2. **Observe UART serial output and wait ~5 minutes before judging a dark screen:**
   - Do not declare a black OLED panel a kernel failure until ~5 minutes have
     elapsed and `iproxy 2222:22` / Dropbear SSH reachability has been checked:
     both `22H390` `d331pap` Summit OLED display-init and iOS 27 `AGXMetalG11` /
     `IOMFB` handoff are unverified on device.
   - If Dropbear SSH is reachable, capture live unified logs with
     `tools/logdev` (`/var/root/oslog`) and crash reports under
     `/var/mobile/Library/Logs/CrashReporter/`.

3. **Failure triage checklist & discriminating tests:**

   | Symptom / Failure Signature | Root Cause | Discriminating Test & Next Action |
   | --- | --- | --- |
   | **`vm_shared_region` / 6 GiB DSC overflow** (`ENOMEM` in `_shared_region_map_and_slide` / `shared_region_map_and_slide_2_np`; PID 1 cannot map `dyld_shared_cache_arm64e` or `libSystem.B.dylib`) | `22H390` `xnu-11417` sets `SHARED_REGION_SIZE_ARM64 = 0x180000000` (6 GiB); iOS 27 DSC + ASLR slide can exceed 6 GiB (`IOS27_A12_PRIOR_ART.md` §3.1). | Inspect `24B156` DSC header virtual span + `maxSlide`. If `> 0x180000000`, add a semantic `vm_shared_region_create` size expansion + `max_slide` clamp resolver in `Sources/Liter8Core/Resolvers/Kernel/` (Milestone M2). |
   | **`mach_msg2` policy bitfield rejection (`MACH64_POLICY_*`)** (`MACH_SEND_INVALID_OPTIONS` / `KERN_INVALID_ARGUMENT` from `mach_msg2_trap` `-47`, or `"could not set up inheritance port"`, MIG `-302`/`-303` in `4822`–`4829`, or BSD `ENOSYS`/`SIGSYS` on syscalls `148`/`149`/`164`/`214`/`215`/`246`/`247`/`249`/`352`) | `xnu-11417` encodes `MACH64_POLICY_*` at `<< 48` while Darwin 26/27 shifts them (`<< 32`), plus deferred-reclamation MIG `4822`–`4829` and 9 new BSD syscalls. | Check serial panic / early `dyld`/`libxpc` trap failure for `mach_msg2_trap` (`x16 = -0x2f`) or `SIGSYS`. If triggered before `DYLD_INTERPOSE` loads, add a semantic `mach_msg2_trap` option-bit translator / `sysent` cave resolver in `Sources/Liter8Core/Resolvers/Kernel/` (Milestone M2). |
   | **PID 1 `/sbin/launchd` `_abort_with_reason(7, 1)`** (`"Attempted to kill init"` panic; serial string `"sysctl hw.jetsam_properties_product_type was not set"` or `"Failed to set hw.mempath"`) | Either `l8hybrid27.dylib` did not interpose PID 1, `<jbroot>/.liter8-hybrid27` (`/private/var/jb/.liter8-hybrid27` in rootless or `/private/var/containers/Bundle/Application/.jbroot-*/.liter8-hybrid27` in RootHide) was not mounted/visible when early `launchd` Jetsam ran, or the product token did not match a staged `com.apple.jetsamproperties.*.plist`. | Verify via SSHRD that `/mnt1/sbin/launchd` weak-loads `/usr/lib/l8hybrid27.dylib` and `<jbroot>/.liter8-hybrid27` is root-owned `0644` (with `/mnt1/usr/lib/.liter8-hybrid27-pid1` armed for early PID 1). If Data `/private/var` mounts **after** `launchd` queries `hw.jetsam_properties_product_type` / `hw.mempath`, move those two OIDs into a `22H390` kernel `sysctl_register_oid` cave or early marker check. |
   | **`Sandbox.kext` Seatbelt denials** (`"failed to populate syscall masks"`, `Sandbox:` denials on `mach-lookup` / `file-read*` / `iokit-open-user-client`, `temporary-sandbox` autoboxing of platform apps, `containermanagerd` failures) | `22H390` (198 ops) vs `24B156` (209 ops) shifts every Seatbelt op ID `>= 2`; or `_hook_cred_label_update_execve` still makes a `HOST_CONTAINERD_PORT` MIG upcall removed in iOS 27. | Confirm `patch-records/boot-hybrid-sep.json` includes `kernel.hybrid-sandbox.eval-allow` and `kernel.hybrid-sandbox.skip-syscall-masks` (`199` total records). Compare `oslog` for `Sandbox:` or `temporary-sandbox`; if `_hook_cred_label_update_execve` autoboxes apps despite `eval-allow`, bypass its `HOST_CONTAINERD_PORT` upcall in `KernelHybridSandboxResolver`. |
   | **`backboardd` / `SpringBoard` black screen** (Dropbear SSH works, kernel healthy, but display dark or `backboardd` / `SpringBoard` crash-looping) | Missing/incompatible `AGXMetalG11` ABI inside iOS 27 `IOGPU`/`Metal`, `.metallib` AIR bitcode incompatibility (`RenderBox` / `QuartzCore` / `CoreUI`), `IOMFB::SwapEnd` (`0x46C+` vs `0x6E0+`) `kIOReturnBadArgument` (`0xe00002c2`), or `22H390` Summit OLED iBoot handoff. | Over SSH, inspect `/var/mobile/Library/Logs/CrashReporter/` and `tools/logdev` (`backboardd`, `SpringBoard`, `iconservicesagent`). No crash loop + SSH alive points to iBoot/Summit panel init; `MTLCreateSystemDefaultDevice() == nil`, `.metallib` compiler abort, or `IOMFB::SwapEnd` `0xe00002c2` isolates the exact Milestone M3 GPU/display bridge target (`IOS27_A12_SEP_GFX_JB_COMPAT.md` Domain 1). |

---

### Phase D — `--with-sep`, Procursus, Irisin / Sileo, and ElleKit verification (once Phase C reaches SSH)

> [!NOTE]
> **Package manager selection (`--pkg-manager <sileo|irisin|both>`) & hardware status:**
> `fw bootstrap`, `fw provision`, `fw hybrid-provision`, and `fw finalize`
> accept `--pkg-manager <sileo|irisin|both>`. On **iOS 27** and **hybrid iOS 27**
> (`24B156` on `22H390`, where `Ramdisk/liter8-boot.json` declares
> `kernelPlan == "boot-hybrid-sep"` or `LITER8_HYBRID_IOS27=1`), `--pkg-manager`
> defaults to **`irisin`** (`Lakr233/Irisin` `v5.1.11`); homogeneous iOS 18
> (`22H390` without hybrid) defaults to **`sileo`**. Pass `--pkg-manager sileo`
> or `--pkg-manager both` if Sileo is desired on hybrid iOS 27. **On-device
> RootHide hybrid iOS 27 (`--jb-mode roothide`) and Irisin `v5.1.11` execution
> remain hardware-unverified.**

1. **Run `fw finalize --with-sep` (check first, then apply, then re-check):**

   Ensure `/sbin/launchd` / `keybagd` / `ctkd` / `securityd` / `l8sepbag` can
   load `/usr/lib/l8hybrid27.dylib` (with `<jbroot>/.liter8-hybrid27` present —
   `/private/var/jb/.liter8-hybrid27` in rootless or
   `/private/var/containers/Bundle/Application/.jbroot-*/.liter8-hybrid27` in
   RootHide) before testing live SEP keybags:

   ```sh
   # Rootless hybrid (defaults to --pkg-manager irisin; pass --pkg-manager both or sileo as needed)
   .build/release/liter8 fw finalize --work-dir work-d331pap-hybrid27 --board d331pap --experimental --with-sep --check
   .build/release/liter8 fw finalize --work-dir work-d331pap-hybrid27 --board d331pap --experimental --with-sep
   .build/release/liter8 fw finalize --work-dir work-d331pap-hybrid27 --board d331pap --experimental --with-sep --check

   # RootHide hybrid (opt-in, hardware-unverified)
   .build/release/liter8 fw finalize --work-dir work-d331pap-hybrid27 --board d331pap --experimental --with-sep --jb-mode roothide [--pkg-manager <sileo|irisin|both>] --check
   .build/release/liter8 fw finalize --work-dir work-d331pap-hybrid27 --board d331pap --experimental --with-sep --jb-mode roothide [--pkg-manager <sileo|irisin|both>]
   ```

   *(Note: until Milestone M2 wires dual-profile `fw finalize`, verify manually
   over SSH that `<jbroot>/bin/sh`, `l8sepbag`, `uicache27`/`uicache`, `Irisin`/`Sileo`, and
   `pfwatch` execute against the `24B156` userland rather than tripping a
   `22H390` guard.)*

2. **Verify live `--with-sep` subsystems over SSH / `tools/logdev`:**

   - **`l8sepbag` + `l8hybrid27` (`aks_unlock_bag`):** Run
     `/var/jb/usr/bin/l8sepbag /var/jb/etc/l8sepbag.kb` and confirm a non-zero
     keybag handle unlocks cleanly (`24B156` 5-scalar calls retried to `4` / `3`
     by `l8hybrid27.dylib` against `22H390` `AppleSEPKeyStore.kext`).
   - **`ctkd` + `l8ctkd.dylib`:** Confirm `l8ctkd` injects into stock `ctkd`
     and SEPOS `SecKeyCreateRandomKey` / `SecKeyCreateAttestation` succeeds.
   - **`securityd` + `l8keychain.dylib` & `trustd` + `l8trustd.dylib`:** Watch
     `tools/logdev -p securityd` for `-25291` errors from any new iOS 27
     keychain class `> 44` (`l8keychain.m` caps extended classes at `44`).
   - **Activation (`mobileactivationd` + `l8act.dylib` + `albert.apple.com`):**
     Check whether `albert.apple.com` issues a valid `activation_record.plist`,
     FairPlay `IC-Info.sisv`, and `apsd` `DeviceCertificate` when `24B156`
     userland metadata pairs with A12 `0x8020` `18.7.12` SEPOS attestation (flag
     any server rejection as an explicit `albert` cross-version gap).
   - **iCloud / CDP (`akd`, `accountsd`, `cdpd`, `l8icloud`, `l8cdp`):** Verify
     `l8cdp` private SPIs (`-[CDPContext _ignoreLockAssertErrors]` and
     `-[CDPContext encodeWithCoder:]`) still resolve on `24B156` `CoreCDP` and
     do not fail with `MKBDeviceLockAssertion` `EINVAL` (`CDPStateError -5300`).

3. **Verify Procursus, Dropbear SSH, Irisin `v5.1.11` / Sileo, and PPL-safe tweak injection:**

   - Run `.build/release/liter8 fw setup-shell --work-dir work-d331pap-hybrid27 --board d331pap --experimental [--jb-mode roothide]` (or verify root shell/PATH over Dropbear SSH; use `tools/sshdev` in RootHide mode so `$JBROOT` is resolved dynamically).
   - Confirm `/var/mobile/jbboot.log` records `sbextissue` (and `persona 99 created` when Sileo/RootHide Manager is used), `l8boot`, and `pfwatch` startup, and verify `fw userspace-reboot [--jb-mode roothide] --check` (noting `l8reboot` remains hardware-unverified on `22H390`).
   - **Irisin `v5.1.11` (`Lakr233/Irisin`, `wiki.qaq.irisin`, hardware-unverified):**
     - When `--pkg-manager` resolves to `irisin` (default on hybrid iOS 27 and iOS 27) or `both`, `device/fetch_payloads.sh` verifies `device/irisin.pin` (`wiki.qaq.irisin_5.1.11_iphoneos-arm64.deb` for rootless, `wiki.qaq.irisin_5.1.11_iphoneos-arm64e.deb` for RootHide), confirms zero `get-task-allow` across `irisin`, `irisind`, `irisin-install`, and `irisin-cli`, preserves extracted entitlements with ad-hoc `flags=0x2`, and in RootHide mode strips `/var/jb/usr/lib` from `irisin`'s `LC_RPATH` (keeping `@loader_path/.jbroot/usr/lib`) and applies `roothide_fixlinks.py`.
     - `device/finalize.sh` installs `irisin.deb` via `dpkg -i`, overlays the host-sanitized `<jbroot>/Applications/irisin.app` (with `.jbroot -> ../../.jbroot` and `apt-mark hold wiki.qaq.irisin` in RootHide mode), registers once via `uicache -p "$JBROOT/Applications/irisin.app"` (guarded by `$JBROOT/.liter8-irisin-registered`), and checks `wiki.qaq.irisin` / `wiki.qaq.irisind` state.
     - **Runtime model & hardware-unverified checks:** Unlike Sileo (`giveMeRoot` `04755` + persona 99), `Applications/irisin.app` escalates over Mach XPC (`wiki.qaq.irisind` LaunchDaemon / Mach service `wiki.qaq.irisin.service`) to `<jbroot>/usr/libexec/irisind`, which validates `audit_token_t` and dispatches package and `IcliKit` registration tasks to `usr/libexec/irisin-install`. On-device execution—specifically AMFI/PPL entitlement acceptance on `22H390` (`25` keys on `irisin`, `143` on `irisin-install`), `wiki.qaq.irisind` XPC activation, LaunchServices registration, post-reboot LaunchDaemon persistence, and the fact that `irisin-install` bypasses `/etc/dpkg/dpkg.cfg.d/` hooks (`liter8-roothide-fixlinks` / `liter8-tweaksign`)—remains **hardware-unverified** (see [`IRISIN_PACKAGE_MANAGER.md`](../research/IRISIN_PACKAGE_MANAGER.md)).
   - **Sileo (`org.coolstar.SileoStore`, when `--pkg-manager sileo` or `both`):**
     Test Sileo installation (`giveMeRoot` / `persona 99` + `dpkg` + `tweaksign.sh`) and confirm LaunchServices registration (`uicache -p "$JBROOT/Applications/Sileo.app"` in RootHide mode, or System `/Applications/Sileo.app` in rootless).
   - **PPL code-signing constraint (MANDATORY):** Verify only pure Objective-C
     (`MSHookMessageEx` / `method_setImplementation`) and `__DATA,__interpose`
     (`DYLD_INTERPOSE`) tweaks—and confirm `finalize.sh` keeps `l8cfprefshook`
     dormant (`T8020` guard). Because `22H390` (`ios18_7_12-22H390-d331`) omits
     `kernel-codesign-invalid`, **`MSHookFunction` / `EKHook` inline text
     patching remains UNSUPPORTED and will kill the process with
     `CODESIGNING / Invalid Page`**.

---

## Instant rollback & emergency recovery

### 1. Instant rollback over SSH (live device, no DFU)

- **Disable `l8hybrid27.dylib` shims immediately** (takes effect on the next
  interposed call with zero edits to `/usr/lib`):

  ```sh
  # Rootless (default)
  rm -f /private/var/jb/.liter8-hybrid27 /private/var/jb/.liter8-hybrid27-product

  # RootHide (--jb-mode roothide)
  rm -f /private/var/containers/Bundle/Application/.jbroot-*/.liter8-hybrid27 \
        /private/var/containers/Bundle/Application/.jbroot-*/.liter8-hybrid27-product
  ```

- **Disable `TweakInject` without cutting off SSH** (`dropbear`/`sshd` are in
  `lhook`'s compiled-in `kHardDeny` list):

  ```sh
  # Rootless (default)
  /var/jb/usr/bin/lhookctl disable && killall SpringBoard

  # RootHide (--jb-mode roothide)
  tools/sshdev 'lhookctl disable && killall SpringBoard'
  # or directly on device:
  /private/var/containers/Bundle/Application/.jbroot-*/usr/bin/lhookctl disable && killall SpringBoard
  ```

- **Disable `--with-sep` activation/iCloud shims cleanly** (reverts `mobileactivationd`
  to hactivation and halts `l8ctkd`/`l8icloud`/`l8cdp` overrides):

  ```sh
  # Rootless (default)
  rm -f /private/var/jb/.liter8-real-activate /private/var/jb/.liter8-icloud /private/var/jb/.liter8-sep-ctkd

  # RootHide (--jb-mode roothide)
  rm -f /private/var/containers/Bundle/Application/.jbroot-*/.liter8-real-activate \
        /private/var/containers/Bundle/Application/.jbroot-*/.liter8-icloud \
        /private/var/containers/Bundle/Application/.jbroot-*/.liter8-sep-ctkd
  ```

### 2. Recovery via `22H390` SSHRD (when hybrid normal boot panics or fails before SSH)

1. Enter pwned DFU, rebuild the `22H390` SSHRD set if `work-d331pap-hybrid27/Ramdisk`
   currently holds normal-boot artifacts (`get-boot` and `get-rd` share
   `Ramdisk/`), and boot `22H390` SSHRD (which runs purely from `22H390` RAM
   and is unaffected by the hybrid System/Preboot volumes):

   ```sh
   .build/release/liter8 fw get-rd \
     --work-dir work-d331pap-hybrid27 \
     --board d331pap --experimental --serial
   .build/release/liter8 fw boot-rd \
     --work-dir work-d331pap-hybrid27 \
     --board d331pap --experimental \
     --serial --irecovery /usr/local/bin/irecovery
   ```

2. Run `fw hybrid-provision --rollback` (which disarms both System
   `/mnt1/usr/lib/.liter8-hybrid27-pid1` and `<jbroot>/.liter8-hybrid27`), or
   mount `System`, `Data`, and `Preboot` via `apfs_role.py` to:
   - Run automated rollback in SSHRD:

     ```sh
     .build/release/liter8 fw hybrid-provision \
       --work-dir work-d331pap-hybrid27 --board d331pap --experimental \
       [--jb-mode roothide] --rollback
     ```

   - Or manually remove `/mnt1/usr/lib/.liter8-hybrid27-pid1` and
     `/mnt2/jb/.liter8-hybrid27` (rootless) or
     `/mnt2/containers/Bundle/Application/.jbroot-*/.liter8-hybrid27` (RootHide),
     alongside `.lhook_enabled`, to test whether the shim caused a crash;
   - Restore `/mnt1/sbin/launchd` from `/mnt1/sbin/launchd.bak` if PID 1
     failed due to a load-command / CodeDirectory issue;
   - Or remove the transplanted `24B156` System/Preboot Cryptex trees and
     restore stock `22H390` rootfs (or perform a clean erase restore using your
     **separate working `22H390` work directory**):

     ```sh
     .build/release/liter8 fw restore-cfw \
       --work-dir work-d331pap-22H390 \
       --board d331pap --experimental
     ```

3. **Returning to standard `22H390` normal boot:**
   Once the phone has a `22H390` rootfs again (never mix a `24B156` rootfs
   with stock `boot-sep`, which lacks `kernel-hybrid-sandbox`), build and boot
   from the separate `22H390` work directory **without** `--hybrid-ios27` or
   `boot-hybrid-sep`:

   ```sh
   .build/release/liter8 fw get-boot \
     --work-dir work-d331pap-22H390 \
     --board d331pap --experimental --with-sep
   .build/release/liter8 fw boot \
     --work-dir work-d331pap-22H390 \
     --board d331pap --experimental --irecovery /usr/local/bin/irecovery
   ```

---

## After a run

Record every executed command, timing, serial console/SSH output, crash log,
and **Observed** divergence in a new `docs/runs/` file following the structure
of [`IOS_27_BETA4_IPHONE11.md`](IOS_27_BETA4_IPHONE11.md). Keep
`iphone11,6-d331pap-22H390+24B156` `.experimental` in `HybridWorkflowRegistry`
until every phase—baseline restore, SSHRD transplant, normal boot, `--with-sep`,
graphics/UI, `finalize`, and repeat boot—has passed on physical `iPhone11,6`
hardware with committed evidence.
