# Boot-Chain Untether and On-Device Re-Exploitation Feasibility (iPhone XS Max `iPhone11,6` / `d331pap`, A12 T8020, iOS 18.7.12 `22H390`)

Status: **research**. Primary target: **iPhone XS Max (`iPhone11,6` / `d331pap`, A12 `t8020`, chip `0x8020`, board `0x1A`) on iOS 18.7.12 (`22H390`)**, kernel `xnu-11417.140.69.706.66~1/RELEASE_ARM64_T8020`, iBoot `11881.140.96.700.4` (sibling board `iPhone11,4` / `d331ap`, board `0x0A`, shares the IPSW, kernelcache, and rootfs). Profile state in Liter8 is **`.experimental` in `DeviceWorkflowRegistry`; the maintainer reports `iPhone11,6` / `d331pap` on `22H390` as hardware-tested on `main` (erase restore, normal boot, reboot, and `--with-sep` live SEPOS/activation/iCloud), but no device-run record exists under `docs/runs/` yet and `iPhone11,4` / `d331ap` remains unconfirmed** ([`Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L963`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L963), [`docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L10-L16`](../runs/IPHONE11_6_22H390_RUNBOOK.md#L10-L16)). The validated `iPhone12,1` (`n104ap`, A13 `t8030`, iOS 27) reference is contrasted where architecture or measured runtime behavior differs.

Every technical claim below is grounded in primary-source repositories (cited with commit SHA, file path, line numbers, and verbatim excerpts) or local Liter8 source files. Any claim lacking a primary source or d331 hardware execution is explicitly marked **UNVERIFIED**.

---

## 1. Why a Full-Reboot Untether Requires a Boot-Chain or Runtime Chain (and Current A12 `22H390` Status)

### 1.1 Why a true full-reboot untether is impossible without an exploit chain

On modern Apple SoCs — including the target **A12 / `t8020`** (`chipID = 0x8020`) as well as the A13 / `t8030` reference — a cold or full hardware reboot tears down volatile DRAM and resets the Application Processor back to immutable mask ROM (SecureROM), which enforces a hardware-rooted chain of trust from flash storage:

1. **BootROM / SecureROM vs. flash boot:** `usbliter8` targets SecureROM only in USB DFU mode and patches SecureROM in volatile SRAM (`ROM_NEW_PA`) for the current boot only (`t8020_shellcode/` / `t8030_shellcode/patch.c`). Normal flash boots pass from SecureROM through LLB and iBoot rather than entering USB DFU, so a DFU BootROM exploit does not execute automatically on reboot without an external USB trigger or a separate persistent flash/boot-chain flaw. On `iPhone11,6` (`d331pap`), `usbliter8` declares A12/T8020 support ([`Elcomsoft/usbliter8` `README.md#L3`](https://github.com/Elcomsoft/usbliter8/blob/ec9b02431d5287373dd4ed9e0bf3c769a8d3360f/README.md#L3), [`docs/plans/XS_MAX_RP2040_PORT_RESEARCH.md#L10`](../plans/XS_MAX_RP2040_PORT_RESEARCH.md#L10)), and one RP2350 pwn pass succeeded into `PWND:[usbliter8]` (`CPID: 0x8020`, `BDID: 0x1a`, `MODEL: d331pap`), though the 3-consecutive-pass repeatability bar was waived and remains unmeasured ([`docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L177`](../plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L177)).
   - Source: [`Elcomsoft/usbliter8` `t8030_shellcode/patch.c`](https://github.com/Elcomsoft/usbliter8/blob/ec9b02431d5287373dd4ed9e0bf3c769a8d3360f/t8030_shellcode/patch.c#L27-L48) (commit `ec9b02431d5287373dd4ed9e0bf3c769a8d3360f`):
     > `SET32(ROM_NEW_PA + 0x79A4, 0x52800020); // mov w0, 1` (`/* force DFU */`)
     > `SET32(ROM_NEW_PA + 0x579c, 0xd2800000); // nop` (`/* sigpatch */`)
2. **PPL (`PMAP_CS`), `StaticTrustCache`, and Sealed System Volume (SSV) enforcement on A12 / `22H390` (vs. SPTM/TXM on A13 / iOS 27):**
   - **A12 `22H390` (`d331pap`) vs. A13 iOS 27 (`n104ap`):** Measured on the extracted `22H390` IPSW (`docs/plans/IPHONE11_4_22H390_PHASE_A.md:178-197`) and encoded in [`Sources/Liter8Core/Firmware/IPSWManifest.swift#L915-L939`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L915-L939), **A12 `t8020` on iOS 18.7.12 ships NO SPTM and NO TXM** (and no `PMP`; `optionalPassthroughFirmware: ["Ap,SecurePageTableMonitor", "PMP"]`, while `WCHFirmwareUpdater` ships and stays mandatory). `has_txm()` returns `False` (`scripts/boot_artifacts.py:79-89`), and `ftap`/`ftsp`/`rfta`/`rfts` in `BuildManifest.plist` are hash-only personalization entries with no `Path`.
   - Instead of SPTM + TXM (which enforce code signing below XNU on A13 iOS 27 `n104ap`), **A12 `t8020` on `xnu-11417` enforces executable trust and restricted entitlements inside Page Protection Layer (`PPL` / `PMAP_CS`)** ([`docs/plans/IPHONE11_4_22H390_PHASE_A.md#L104-L110`](../plans/IPHONE11_4_22H390_PHASE_A.md#L104-L110), [`Sources/Liter8Core/Resolvers/Kernel/KernelPPLTrustCacheResolver.swift#L3-L5`](../../Sources/Liter8Core/Resolvers/Kernel/KernelPPLTrustCacheResolver.swift#L3-L5), [`#L150-L231`](../../Sources/Liter8Core/Resolvers/Kernel/KernelPPLTrustCacheResolver.swift#L150-L231)), paired with **`StaticTrustCache`** on normal boot (`normalBootUsesStaticTrustCache: true`, [`IPSWManifest.swift#L937`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L937) — unlike `n104ap`, which boots both modes with `RestoreTrustCache`), plus SSV/data-protection kernel panic gates.
   - Reference contrast (`n104ap` / iOS 27 SPTM+TXM): [`apple-oss-distributions/xnu` `bsd/kern/code_signing/txm.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/code_signing/txm.c#L57-L60) (commit `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`):
     > `The TrustedExecutionMonitor environment works in tandem with the SPTM to provide code signing and memory isolation enforcement for data structures critical to ensuring that all code executed on the system is authorized to do so.`
   - SSV/data-protection gates shared by `kernelcache.release.iphone11` (`xnu-11417`): [`Sources/Liter8Core/Resolvers/Kernel/KernelPanicResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelPanicResolver.swift#L19-L24) records the four SSV/data-protection kernel panic gates that must be bypassed in memory when booting a modified rootfs: `"Failed to find the root snapshot"`, `"root volume seal is broken"`, `"rootvp not authenticated after mounting"`, and `"unencrypted data volume is not allowed"`.

Because DRAM is cleared and SecureROM / LLB / iBoot (`11881.140.96`) / PPL re-verify every stage from scratch on a full reboot, achieving a true full-reboot untether on `iPhone11,6` (`22H390`) requires one of two things that run automatically without external hardware:

- A **persistent boot-chain exploit** stored on flash (LLB or iBoot) that defeats Image4 signature/CTRR checks before XNU starts, or
- A **persistent userspace untether + kernel/PPL exploit chain** that executes automatically after stock boot and re-patches the running system on every reboot.

### 1.2 No public exploit exists for the full boot chain of A12 (`iPhone11,6`) on iOS 18.7.12 (`22H390`)

Every public primary source inspected confirms that no public full-boot-chain untether (nor even a public semi-untethered kernel/PPL chain) exists for A12 (`t8020`) on iOS 18.7.12 (`22H390`):

- **`checkm8` / `palera1n` do not cover A12/A13:**
  - [`axi0mX/ipwndfu` `README.md`](https://github.com/axi0mX/ipwndfu/blob/0e28932ec6a2a570b10fd77e50bda4216418cd98/README.md#L16) (commit `0e28932ec6a2a570b10fd77e50bda4216418cd98`):
    > `current SoC support: s5l8947x, s5l8950x, s5l8955x, s5l8960x, t8002, t8004, t8010, t8011, t8015`
  - [`palera1n/palera1n` `src/dfuhelper.c`](https://github.com/palera1n/palera1n/blob/3ba32c40dbd90b9bcff1a71b5f9ee26c3388b0ad/src/dfuhelper.c#L73) (commit `3ba32c40dbd90b9bcff1a71b5f9ee26c3388b0ad`):
    > `LOG(LOG_WARNING, "palera1n doesn't and never will work on A12+ (arm64e)");`
- **`Dopamine` is semi-untethered (not boot-chain) and stops at iOS 18.7.1 on iOS 18 (excluding `18.7.12` / `22H390`, and stops at `26.0.1` overall on A12/A13):**
  - [`opa334/Dopamine` `README.md`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/README.md#L5) (commit `5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88`):
    > `A rootless semi-untethered jailbreak for iOS 15.0 - 17.3.1 (arm64e), iOS 15.0 - 18.7.1, 26.0 - 26.0.1 (A12/A13) and iOS 15.0 - 18.7.1 (arm64).`
- **Every public A12/A13 post-18.7.1 boot-chain workflow is tethered on `usbliter8` DFU:**
  - [`Elcomsoft/usbliter8` `README.md`](https://github.com/Elcomsoft/usbliter8/blob/ec9b02431d5287373dd4ed9e0bf3c769a8d3360f/README.md#L3) (commit `ec9b02431d5287373dd4ed9e0bf3c769a8d3360f`):
    > `Tethered bootrom exploit for Apple A12, S4/S5 & A13 SoCs (A12X/Z can theoretically be supported as well, but it's not implemented yet).`
  - [`Leeksov/usbliter8ra1n` `README.md`](https://github.com/Leeksov/usbliter8ra1n/blob/b12a617291a740615f3b1697a403b96e422d9eb4/README.md#L3-L5) (commit `b12a617291a740615f3b1697a403b96e422d9eb4`):
    > `Tethered jailbreak research toolkit for A12/A13 devices via the usbliter8 BootROM exploit.`
    > `Patches every layer of the boot chain: SecureROM → iBoot → SPTM → TXM → Kernel → Userland SSH.`
  - [`34306/usbliter8-fun` `README.md`](https://github.com/34306/usbliter8-fun/blob/9b8cc520c136631a55267e6d64658c3bd515f188/README.md#L11) (commit `9b8cc520c136631a55267e6d64658c3bd515f188`) and [`Mac-XK/ios27-jb-kit` `README.md`](https://github.com/Mac-XK/ios27-jb-kit/blob/49ce51082dbd687ef7966aa095bf8d4f1715234d/README.md#L15) (commit `49ce51082dbd687ef7966aa095bf8d4f1715234d`) likewise document strictly tethered USB DFU boot workflows.

Whether any private, unpublished A12 LLB/iBoot (`11881.140.96`) or iOS 18.7.12 (`22H390`) runtime untether exists outside public repositories is **UNVERIFIED**.

### 1.3 Why `usbliter8` / `checkm8`-class BootROM exploits require external USB host hardware

Both `checkm8` and `usbliter8` exploit USB stack / controller flaws inside SecureROM while the iOS device is acting as a USB **peripheral** in DFU mode, which fundamentally requires an external USB **host** to send exploit traffic over the cable. `usbliter8` imposes an even stricter microcontroller requirement (RP2350 PIO USB host for the operator's XS Max port per [`docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L95-L105`](../plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L95-L105)) than `checkm8`:

- **Why a standard Mac/PC USB host stack cannot trigger `usbliter8`:**
  - [`Elcomsoft/usbliter8` `README.md`](https://github.com/Elcomsoft/usbliter8/blob/ec9b02431d5287373dd4ed9e0bf3c769a8d3360f/README.md#L13-L28) (commit `ec9b02431d5287373dd4ed9e0bf3c769a8d3360f`):
    > `The exploit abuses a very low level bug of the USB controller. This means that default Mac/PC USB stack can't normally reach it. So instead we use Raspberry Pi's RP2350-based microcontroller boards.`
    > `RP2040 can be theoretically used as well, but this is currently NOT very stable and Apple A13 SoC does NOT work at all.`
  - Note on RP2040 vs. RP2350 for XS Max (`t8020`): [`docs/plans/XS_MAX_RP2040_PORT_RESEARCH.md#L20,L49`](../plans/XS_MAX_RP2040_PORT_RESEARCH.md#L20) notes that RP2040 reliability on A12 XS Max is **UNVERIFIED**, and [`docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L95-L105`](../plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L95-L105) records the operator decision gating Phase 0 on the RP2350 transport.
  - [`Elcomsoft/usbliter8` `exploit.c`](https://github.com/Elcomsoft/usbliter8/blob/ec9b02431d5287373dd4ed9e0bf3c769a8d3360f/exploit.c#L251-L315) and [T8030 transfer code](https://github.com/Elcomsoft/usbliter8/blob/ec9b02431d5287373dd4ed9e0bf3c769a8d3360f/exploit.c#L583-L619) show the exact wire-level reason:
    1. `pb_transfer()` disables microcontroller interrupts (`save_and_disable_interrupts()`) and directly drives the PIO USB state machine (`pio_usb_bus_prepare_receive`, `pio_usb_bus_send_token`, `pio_usb_bus_usb_transfer`, `pio_usb_bus_start_receive`, `pio_usb_bus_wait_handshake`).
    2. `crazy_transfer()` and `push_base()` send `USB_PID_SETUP` tokens paired with **4-byte** `DATA0` packets (`uint32_t pattern; ... pb_data(USB_PID_DATA0, ..., sizeof(pattern), encoded)`), violating standard 8-byte USB SETUP packet length enforced by standard OS/xHCI host controllers, and rely on tight microsecond race delays (`crazy_delay`, `sleep_us`).
- **DFU source constraint in `usbliter8`:**
  - [`Elcomsoft/usbliter8` `README.md`](https://github.com/Elcomsoft/usbliter8/blob/ec9b02431d5287373dd4ed9e0bf3c769a8d3360f/README.md#L38-L41):
    > `1. Enter DFU mode. Do this while device is connected to your Mac/PC`
    > `    * Do NOT enter DFU by breaking LLB - this will not work`
  - It also requires replugging from the RP2350 board back to the Mac/PC after reaching `PWND:[usbliter8]` (`README.md:71-81`) so `usbliter8ctl` can issue standard USB control transfers (`DFU_DNLOAD`, `CUSTOM_BOOT`, `DFU_ABORT`) over `0x05AC:0x1227`.
- **Comparison with `checkm8`:** Even `checkm8` (which runs from a macOS/Linux PC via `libusb`/`IOKit` rather than PIO bit-banging) still requires an external USB host connected while the device is in DFU mode, and is sensitive to host USB controller and cable behavior:
  - [`axi0mX/ipwndfu` `README.md`](https://github.com/axi0mX/ipwndfu/blob/0e28932ec6a2a570b10fd77e50bda4216418cd98/README.md#L25-L27): `1. Use a cable to connect device to your Mac. Hold buttons as needed to enter DFU Mode.`
  - [`palera1n/palera1n` `README.md`](https://github.com/palera1n/palera1n/blob/3ba32c40dbd90b9bcff1a71b5f9ee26c3388b0ad/README.md#L70-L76): warns that USB-C cables can fail DFU assertion, AMD desktop USB controllers have low success rates, and Apple Silicon Macs may require unplugging/replugging.

---

## 2. What Actually Exists in checkm8-Era Jailbreaks

### 2.1 `checkra1n` on-device loader and daemon

The `checkra1n` desktop app, `Loader.app`, and `loaderd` were never open-sourced:

- Source: [`checkra1n/BugTracker#566`](https://github.com/checkra1n/BugTracker/issues/566) quotes the checkra1n FAQ:
  > `We will release the full checkra1n source once we have a Windows GUI version. ... But PongoOS, the kernel patchfinder and the SEP exploit are already open source on GitHub.`

Because `Loader.app` and the daemon binary are closed-source, their exact internal UI strings are **UNVERIFIED** from source. However, open-source `checkra1n/PongoOS` headers and `checkra1n/BugTracker` maintainer statements establish what the on-device daemon actually implements and why it cannot re-enter DFU or re-jailbreak across reboots:

- **Daemon XPC scope (`loaderd`):** [`checkra1n/PongoOS` `include/loader_xpc_service.h`](https://github.com/checkra1n/PongoOS/blob/4c9b7541629234147fcc778f0ce4162482aaccef/include/loader_xpc_service.h#L44-L46) (commit `4c9b7541629234147fcc778f0ce4162482aaccef`) defines only three actions:
  > `#define LOADERD_ACTION_CHECK_SNAPSHOT "verify"`
  > `#define LOADERD_ACTION_BOOTSTRAP "bootstrap"`
  > `#define LOADERD_ACTION_RESTORE_ROOTFS "restore_rootfs"`
  There is no XPC action to enter BootROM DFU or re-exploit the device.
- **Volatility across reboot:** In [`checkra1n/BugTracker#110`](https://github.com/checkra1n/BugTracker/issues/110), team members explain that `checkra1nfs` is mounted read-only, `loader.app` is placed in a temporary directory under `/var`, and `"It doesn't even show on reboot, because it's only stored in a temp place!"`.
- **No self-re-exploitation or untether path:** In [`checkra1n/BugTracker#2185`](https://github.com/checkra1n/BugTracker/issues/2185), checkra1n contributors explicitly reject integrating a userspace untether into checkra1n's PongoOS flow:
  > `Nope. This exploit is something that will fit into unc0ver or Taurine, but not checkra1n. Can't run Pongo, can't patch the kernel, can't boot offa ramdisk.`

Thus, checkra1n's on-device loader/daemon only manages post-boot bootstrap/rootfs state (`verify`, `bootstrap`, `restore_rootfs`); it does **not** re-enter DFU on its own. Re-jailbreaking after a full reboot requires plugging into a host (macOS, Linux, or portable Pi/Android dongle) and following manual DFU entry prompts.

### 2.2 `odysseyra1n`

`odysseyra1n` is not a boot-chain or re-exploitation tool; it is a post-boot bootstrap replacement script executed over USB SSH *after* `checkra1n` has already booted a jailbroken kernel via DFU:

- Source: [`coolstar/Odyssey-bootstrap` `procursus-deploy-linux-macos.sh`](https://github.com/coolstar/Odyssey-bootstrap/blob/6857a822c8f519ba91dbcc1c5176cd82163ce3ff/procursus-deploy-linux-macos.sh#L72-L108) (commit `6857a822c8f519ba91dbcc1c5176cd82163ce3ff`):
  > `mount -o rw,union,update /dev/disk0s1s1`
  > `rm -rf /etc/{alternatives,apt,ssl,ssh,dpkg,profile{,.d}} /Library/dpkg /var/{cache,lib}`
  > `gzip -d bootstrap_${CFVER}.tar.gz`
  > `tar --preserve-permissions -xkf bootstrap_${CFVER}.tar -C /`
  > ...
  > `IPROXY=$(iproxy 28605 44 >/dev/null 2>&1 & echo $!)`

Because `odysseyra1n` replaces only userland packages (Procursus, Sileo, libhooker) while leaving kernel booting entirely to `checkra1n`, a full reboot still returns the device to stock iOS and requires a host running `checkra1n` from DFU.

### 2.3 `palera1n` rootless semi-tethered design (and why it still requires a host/dongle on full reboot)

`palera1n` replaces `checkra1n`'s closed-source ramdisk/loader stack for iOS 15+ (where SSV prevents modifying `/`), while preserving the exact same checkm8 tethered boot dependency:

1. **Host DFU + PongoOS + KPF injection:**
   - [`palera1n/palera1n` `src/dfuhelper.c`](https://github.com/palera1n/palera1n/blob/3ba32c40dbd90b9bcff1a71b5f9ee26c3388b0ad/src/dfuhelper.c#L115-L120) commands `lockdownd` to enter **Recovery mode**, then walks the user through timed hardware button holds to enter DFU.
   - [`palera1n/palera1n` `src/exec_checkra1n.c`](https://github.com/palera1n/palera1n/blob/3ba32c40dbd90b9bcff1a71b5f9ee26c3388b0ad/src/exec_checkra1n.c#L40-L85) runs the embedded checkm8 exploit and uploads `Pongo.bin`.
   - [`palera1n/palera1n` `src/pongo_helper.c`](https://github.com/palera1n/palera1n/blob/3ba32c40dbd90b9bcff1a71b5f9ee26c3388b0ad/src/pongo_helper.c#L70-L120) uploads `checkra1n-kpf-pongo`, `palerain_flags`, the ramdisk DMG, and `binpack`, then runs `bootx`.
2. **In-memory kernel patches + `fakedyld` / `jbinit`:**
   - [`palera1n/PongoOS` (`iOS15` branch) `checkra1n/kpf/dyld.c`](https://github.com/palera1n/PongoOS/blob/e98323f8a09abd80fc4cbcd74dee023b91a1ec22/checkra1n/kpf/dyld.c#L65-L75) and [`ramdisk.c`](https://github.com/palera1n/PongoOS/blob/e98323f8a09abd80fc4cbcd74dee023b91a1ec22/checkra1n/kpf/ramdisk.c#L69-L76) (commit `e98323f8a09abd80fc4cbcd74dee023b91a1ec22`) patch XNU in RAM to boot the uploaded ramdisk (`ramfile://checkra1n`) and allow an alternate dyld path (`"So instead of checking the path, we just always override it either with our custom dyld path if it exists, and with /usr/lib/dyld otherwise"`; [`palera1n/palera1n` `docs/palera1n.1`](https://github.com/palera1n/palera1n/blob/3ba32c40dbd90b9bcff1a71b5f9ee26c3388b0ad/docs/palera1n.1#L220-L225) documents the ramdisk containing a fake `/usr/lib/dyld`).
   - [`palera1n/jbinit` `src/fakedyld/main/fakedyld.c`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/fakedyld/main/fakedyld.c#L69-L122) (commit `df653b8a4cc30cdc3bcec65d4aff0ed7b598da22`) writes `/cores/payload.dylib` and patched `/cores/usr/lib/dyld`, prepares `launchd_envp` with `DYLD_INSERT_LIBRARIES=/cores/payload.dylib`, `JB_PINFO_FLAGS`, `JB_ROOT_PATH`, and `JB_TWEAKLOADER_PATH`, and calls `execve("/sbin/launchd", ...)`.
   - [`palera1n/jbinit` `src/payload/loader/prelaunchd.c`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/payload/loader/prelaunchd.c#L38-L46) mounts `ramfile://checkra1n` onto `/cores/binpack` and `loader.dmg` onto `/cores/binpack/Applications`, and [`create_var_jb.c`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/payload/loader/create_var_jb.c#L87-L109) symlinks `/var/jb` to the Preboot jailbreak directory.
3. **On-device loader capabilities:**
   - [`palera1n/loader` `LREnvironment+reset.swift`](https://github.com/palera1n/loader/blob/9faf50968854aa47de65231e2985d60f6944d627/Loader/Utilities/Environment/LREnvironment+reset.swift#L46-L65) (commit `9faf50968854aa47de65231e2985d60f6944d627`) implements:
     ```swift
     func reboot() {
         Self.execute(.binpack("/bin/launchctl"), ["reboot"])
     }
     func rebootUserspace() {
         Self.execute(.binpack("/bin/launchctl"), ["reboot", "userspace"])
     }
     func enterRecovery() {
         _ = Self.nvram("auto-boot", "false")
         reboot()
     }
     ```
   - `enterRecovery()` enters **iBoot Recovery mode** (`auto-boot=false`), **not** BootROM DFU mode.

**Why `palera1n` rootless still requires a host/dongle on full reboot:** Everything that disables code signing and injects jailbreak userland (KPF kernel patches, `/cores` ramdisk, `binpack`, and `fakedyld` injection into `/sbin/launchd`) exists strictly in volatile DRAM pushed over USB from BootROM DFU. On a full reboot, the sealed SSV root filesystem boots stock XNU and stock `/sbin/launchd`; `/var/jb` stays dormant on the Preboot volume until an external host/dongle re-exploits checkm8 in DFU mode.

---

## 3. Can A12/A13 BootROM DFU Be Re-Triggered from iOS Userspace or Kernel?

### 3.1 What userspace and kernel mechanisms can actually trigger

Primary sources confirm that iOS userspace and kernel interfaces can trigger **iBoot Recovery mode**, **normal reboot**, or **kernel panic/halt**, **not** BootROM DFU mode:

1. **Lockdown / Userspace (`lockdownd` / `nvram`):**
   - [`libimobiledevice/libimobiledevice` `tools/ideviceenterrecovery.c`](https://github.com/libimobiledevice/libimobiledevice/blob/844a88b8acaf531c6b80f8163b7a2f7ebb76b200/tools/ideviceenterrecovery.c#L117) (commit `844a88b8acaf531c6b80f8163b7a2f7ebb76b200`) calls `lockdownd_enter_recovery(client)`, which sets NVRAM `auto-boot=false` and reboots into iBoot Recovery mode.
   - [`palera1n/loader` `LREnvironment+reset.swift`](https://github.com/palera1n/loader/blob/9faf50968854aa47de65231e2985d60f6944d627/Loader/Utilities/Environment/LREnvironment+reset.swift#L62-L64) does the same via `nvram("auto-boot", "false")` + `launchctl reboot`.
   - [`doronz88/pymobiledevice3` `pymobiledevice3/restore/dfu_guide.py`](https://github.com/doronz88/pymobiledevice3/blob/f2146caddff0556099deed3bd59d0ed26d3ba1b0/pymobiledevice3/restore/dfu_guide.py#L9) (commit `f2146caddff0556099deed3bd59d0ed26d3ba1b0`) confirms:
     > `Apple documents only the Recovery mode sequences; the DFU sequences below are the widely used ones.`
2. **XNU Kernel (`reboot_kernel`, `IOPlatformExpert`, `IONVRAM`):**
   - [`apple-oss-distributions/xnu` `bsd/kern/kern_shutdown.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_shutdown.c#L337-L355) and [`osfmk/arm64/machine_routines.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/arm64/machine_routines.c#L896-L904) dispatch `kPERestartCPU`, `kPEHaltCPU`, `kPEUPSDelayHaltCPU`, or `RB_PANIC`.
   - [`apple-oss-distributions/xnu` `iokit/Kernel/IONVRAM.cpp`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IONVRAM.cpp#L224-L232) lists standard firmware NVRAM keys (`auto-boot?`, `boot-args`, `boot-command`, `boot-device`), which are interpreted by **iBoot/LLB** after BootROM has already handed off control.
   - Note that `usbliter8` explicitly forbids LLB-broken DFU fallback anyway (`Elcomsoft/usbliter8` `README.md:39`: `"Do NOT enter DFU by breaking LLB - this will not work"`).
3. **Why legacy `kDFU` does not apply to A12/A13:**
   - [`LukeZGD/Legacy-iOS-Kit` `restore.sh`](https://github.com/LukeZGD/Legacy-iOS-Kit/blob/ddc20e5a84d03fe2ab67922a2ddfa9ec032922f3/restore.sh#L2308-L2361) (commit `ddc20e5a84d03fe2ab67922a2ddfa9ec032922f3`) implements `--kdfu` via 32-bit `kloader` (`kloader /tmp/pwnediBSS`), which runs an unsigned iBSS directly from a jailbroken 32-bit kernel in RAM rather than resetting into SecureROM USB DFU. That mechanism does not bypass BootROM/KTRR/CTRR/PPL on A12 (or SPTM on A13).

### 3.2 `ioreg`/`AAPL,dfu`, `mobile_gestalt`, and `iofid`: **UNVERIFIED**

Searches across public GitHub code and Apple OSS repositories found **no primary source** supporting any A12/A13 BootROM DFU reset trigger via `AAPL,dfu`, `iofid`, `ioreg`, or `mobile_gestalt`:

- GitHub code search for `"AAPL,dfu"` returned zero repositories.
- GitHub code search for `"iofid"` returned zero Apple/iOS/DFU repositories (only unrelated filesystem and ontology repositories).
- Public MobileGestalt usage (`palera1n/loader` [`MobileGestalt.h`](https://github.com/palera1n/loader/blob/9faf50968854aa47de65231e2985d60f6944d627/Loader/Supporting%20Files/Headers/MobileGestalt.h#L1-L18)) is a read-only device capability query interface (`MGCopyAnswer`), not a hardware reset control plane.
- Public XNU (`apple-oss-distributions/xnu` `f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`) exposes no `AAPL,dfu` or `iofid` BootROM-entry selector in `IOPlatformExpert.cpp`, `IONVRAM.cpp`, or `kern_shutdown.c`.

Accordingly, any claim that iOS userspace or kernel on A12/A13 can programmatically re-trigger BootROM DFU via `ioreg`/`AAPL,dfu`, `mobile_gestalt`, or `iofid` is **UNVERIFIED**.

### 3.3 The fundamental architectural block even if DFU could be triggered

Even hypothetically, if an undocumented hardware/PMU register or accessory command could force an A12/A13 SoC into BootROM DFU on reset, **the device still could not self-exploit**:

- In BootROM DFU mode, the A12/A13 Application Processor is reset and running SecureROM's USB DFU device stack, waiting as a USB **peripheral** (`0x05AC:0x1227`).
- Executing `usbliter8` requires an external PIO USB **host** (specifically RP2350) actively driving 4-byte `USB_PID_SETUP` transactions on the USB D+/D- lines (`Elcomsoft/usbliter8` `exploit.c:251-316`). An iOS device reset into BootROM cannot run host-side PIO code against its own USB peripheral port.

---

## 4. "Bootchainless" Alternatives: Userspace Reboot (`ldrestart` / `reboot3`) vs. Full, Firmware, and Panic Reboots

When a tethered or semi-untethered kernel is already booted, userland can be restarted without crossing a hardware/boot-chain reset boundary, preserving all in-memory kernel patches (and PPL state on A12 `22H390`, or TXM/SPTM state on A13 iOS 27).

### 4.1 `ldrestart` vs. `reboot3(RB2_USERREBOOT)`

| Mechanism | Primary source & call | What restarts | What persists |
| :--- | :--- | :--- | :--- |
| `ldrestart` | [`coolstar/uikittools-ng` `ldrestart.c`](https://github.com/coolstar/uikittools-ng/blob/b38a6e8423499e7a2bfb3cfec493b6e823d4ee50/ldrestart.c#L45-L133) (`b38a6e8423499e7a2bfb3cfec493b6e823d4ee50`): XPC `ROUTINE_LIST` (`0x32f`) + `ROUTINE_STOP` (`0x32e`) | Enumerated `launchd` daemons (skipping `jailbreakd`, `com.apple.MobileFileIntegrity`, `amfidebilitate`) | XNU kernel, PID 1 `launchd`, kernel patches, trustcaches, mounts |
| Userspace reboot (`reboot3(RB2_USERREBOOT)` / `launchctl reboot userspace`) | [`ProcursusTeam/launchctl` `reboot.c`](https://github.com/ProcursusTeam/launchctl/blob/9b5578348f69001c765bfd35aa2a38e3af3dc1fd/reboot.c#L38-L60) (`9b5578348f69001c765bfd35aa2a38e3af3dc1fd`); [`palera1n/jbinit` `reboot3.c`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/payload/jailbreakd/reboot3.c#L29-L80) (`df653b8a4cc30cdc3bcec65d4aff0ed7b598da22`); [`apple/security-pcc` `DInitUSR.swift`](https://github.com/apple/security-pcc/blob/785eeabb6dc076cd94b620436296bc45987d9020/darwinOSBits/DarwinInit/Models/DInitUSR.swift#L56-L60) (`785eeabb6dc076cd94b620436296bc45987d9020`) | All userland processes **and** PID 1 `launchd` itself (`RB2_USERREBOOT = 0x2000000000000000llu`; requires `com.apple.private.xpc.launchd.userspace-reboot` entitlement when brokered) | XNU kernel in DRAM, kernel text/data patches, PPL state (A12 `22H390`) or TXM/SPTM state (A13 iOS 27), loaded trustcaches, kernel personas, `launchd` `environ` |
| Full reboot / L2 or WDT reset / Panic reboot | [`ProcursusTeam/launchctl` `reboot.c`](https://github.com/ProcursusTeam/launchctl/blob/9b5578348f69001c765bfd35aa2a38e3af3dc1fd/reboot.c#L40) (`RB2_FULLREBOOT = 0x8000000000000000llu`); [`xnu` `bsd/sys/reboot.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/sys/reboot.h#L90-L92) (`RB_PANIC`, `RB_PANIC_FORCERESET`); [`xnu` `kern_shutdown.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_shutdown.c#L186-L359); [`xnu` `machine_routines.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/osfmk/arm64/machine_routines.c#L896-L904); [`AsahiLinux/m1n1` `src/wdt.c`](https://github.com/AsahiLinux/m1n1/blob/1c6e5d8914628250709350418546f6bdc426f8cd/src/wdt.c#L51-L59) (`1c6e5d8914628250709350418546f6bdc426f8cd`) | Entire SoC / AP / DRAM / BootROM -> LLB -> iBoot (`11881.140.96` on `22H390`) -> XNU (`xnu-11417` + PPL; or SPTM -> TXM -> XNU on A13 iOS 27) | **Nothing** in volatile RAM; all kernel/iBoot (and TXM on A13) patches are lost |

### 4.2 Why kernel patches survive `RB2_USERREBOOT` in XNU

XNU explicitly distinguishes a userspace reboot from `reboot_kernel()` / `PEHaltRestart(kPERestartCPU)`:

- Source: [`apple-oss-distributions/xnu` `libkern/c++/OSKext.cpp`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libkern/c%2B%2B/OSKext.cpp#L16999-L17016):
  > `if (changed) { OSKext::setWillUserspaceReboot(); }`
  > `static SYSCTL_PROC(_kern, OID_AUTO, willuserspacereboot, ...)`
- Source: [`apple-oss-distributions/xnu` `bsd/kern/kern_shutdown.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_shutdown.c#L155-L160):
  > `int get_system_inuserspacereboot() { /* set by launchd before performing a userspace reboot */ return OSKextIsInUserspaceReboot(); }`
- Source: [`apple-oss-distributions/xnu` `bsd/kern/kern_newsysctl.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_newsysctl.c#L2921-L2923):
  > `SYSCTL_STRING(_kern, OID_AUTO, bootsessionuuid, CTLFLAG_RD | CTLFLAG_LOCKED, &bootsessionuuid_string, sizeof(bootsessionuuid_string), "");`

Because `PEHaltRestart(kPERestartCPU)` is never called during `RB2_USERREBOOT`, XNU never yields control back to SecureROM/iBoot. Modern jailbreaks rely on two patterns to survive `RB2_USERREBOOT` cleanly:

1. **Re-injection and primitive handoff (`Dopamine`):**
   - [`opa334/Dopamine` `BaseBin/launchdhook/src/main.m`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/launchdhook/src/main.m#L185-L190) sets `DYLD_INSERT_LIBRARIES` and `DOPAMINE_INITIALIZED=1` in `launchd`'s environment before the new `launchd` spawns.
   - [`opa334/Dopamine` `BaseBin/boomerang/src/main.c`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/boomerang/src/main.c#L45-L60) transfers a Mach server port via `launchd`'s `registeredPorts[2]` so `launchdhook` recovers kernel `physrw` primitives after `RB2_USERREBOOT` without re-exploiting.
2. **Watchdog escalation interception (`watchdoghook`):**
   - [`opa334/Dopamine` `BaseBin/watchdoghook/src/main.m`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/watchdoghook/src/main.m#L28-L37) hooks `IOWatchdog` (`IOConnectCallStructMethod` selector 2) so a userspace watchdog failure triggers `reboot3(RB2_USERREBOOT)` instead of a hardware watchdog panic reboot.

Note that exact Apple-internal `launchd` teardown steps inside iOS 15-27 during `reboot3(RB2_USERREBOOT)` are **UNVERIFIED** from source because Apple does not publish modern iOS `launchd` source.

### 4.3 Contrast with full reboot, L2/firmware reboot, and panic reboot

- **Full reboot (`RB2_FULLREBOOT` -> `reboot_kernel` -> `host_reboot` -> `PEHaltRestart(kPERestartCPU)`):** Unmounts filesystems, signals IOKit power management, and triggers an SoC hardware reset (`xnu/bsd/kern/kern_shutdown.c:186-359`, `machine_routines.c:896-904`).
- **L2 / firmware / watchdog reboot:** Hardware watchdog (`wdt_reboot()` in `AsahiLinux/m1n1` `src/wdt.c:51-59`) or PMU/SMC power-domain reset resets the AP and L2/SoC state directly in silicon, bypassing OS shutdown and restarting at SecureROM.
- **Panic reboot (`RB_PANIC`, `RB_PANIC_FORCERESET`, unhandled kernel panic):** Enters `panic_kernel()` (`xnu/bsd/kern/kern_shutdown.c:164,191-193,337-339`) and performs a hardware reset via `PEHaltRestart`.

All three clear volatile DRAM and restart SecureROM -> LLB -> iBoot -> XNU (plus PPL on A12 `22H390`, or SPTM -> TXM on A13 iOS 27), wiping every tethered kernel and iBoot patch (and TXM on A13). Moreover, "bootchainless" userspace reboots can only **preserve** an already-patched running kernel; they cannot **bootstrap** kernel patches from a cold stock boot without an initial BootROM or runtime exploit.

---

## Relevance to Liter8 (`iPhone11,6` / `d331pap`, A12 T8020, `22H390`)

Profile `iphone11,6-d331pap-22H390` (alongside `iphone11,4-d331ap-22H390`) is **`.experimental` in `DeviceWorkflowRegistry`; the maintainer reports `iPhone11,6` / `d331pap` on `22H390` as hardware-tested on `main` (erase restore, normal boot, reboot, and `--with-sep` live SEPOS/activation/iCloud), but no device-run record exists under `docs/runs/` yet and `iPhone11,4` / `d331ap` remains unconfirmed** (`Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L963`); what is still missing is a written device-run record, not a boot (`docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L10-L16`, `fixtures/22H390/README.md#L212`)**.

1. **Tethered RP2350 + `usbliter8ctl` boot is structurally unavoidable for `iPhone11,6` on `22H390`:** Liter8's split between RP2350 `usbliter8` DFU exploitation (`tools/usbliter8ctl`, `scripts/device_boot.py`) and Swift semantic patching of iBSS, iBEC, DeviceTree, and kernelcache `xnu-11417.140.69.706.66~1` (`Sources/Liter8Core/Resolvers/`, `scripts/boot_artifacts.py`) matches the hard boundary of A12 iOS 18.7.12 (`22H390`) security: `Dopamine` stops at iOS 18.7.1 on A12 (`opa334/Dopamine` `README.md:5`), `checkm8`/`palera1n` exclude A12+, and no public iBoot `11881.140.96` flash exploit or `22H390` runtime exploit chain exists to replace DFU pwn.
2. **A12 `22H390` (`d331pap`) vs. A13 iOS 27 (`n104ap`) boot-chain differences:**
   - **No SPTM / TXM / PMP:** `d331pap` declares `optionalPassthroughFirmware: ["Ap,SecurePageTableMonitor", "PMP"]` (`IPSWManifest.swift:938`) and omits `txm-boot-permissive` / `txm-restore` (`scripts/boot_artifacts.py:79-89`), whereas `n104ap` sends and patches SPTM/TXM/PMP.
   - **PPL (`PMAP_CS`) + `StaticTrustCache`:** Instead of TXM, `ios18_7_12-22H390-d331` patches PPL loaded-trust-cache (`KernelPPLTrustCacheResolver`, `t8020-loaded-trust-cache-xnu11417-v1`, trust level 8) and PPL restricted entitlements (`KernelPPLRestrictedEntitlementsResolver`, `t8020-pmap-cs-devmode-xnu11417-v1`) (`Sources/Liter8Core/Profiles/FirmwareProfile.swift#L124-L164`), and `normalBootUsesStaticTrustCache: true` (`IPSWManifest.swift:937`) sends `StaticTrustCache.img4` (`trst`) on normal boot instead of `n104`'s `RestoreTrustCache.img4`.
   - **IM4P compression, empty Summit display plan, and missing `kernel-codesign-invalid`:** `d331pap` sets `preservesIM4PCompression: true` (`IPSWManifest.swift:936`, vs. `false` on `n104`) and empty `normalIBSSAdditionalPlans` / `restoreIBSSAdditionalPlans` (`IPSWManifest.swift:934-935`, because neither display plan matches iBoot `11881.140.96`). Live `boot-jit` resolves 134 records on `22H390` (`boot-public` 131 + `KernelPPLRestrictedEntitlementsResolver` 2 + `KernelExceptionPortResolver` 1; pre-`a536a58` fixture pins 132) with **no** `kernel-codesign-invalid` relaxation (`KernelCodeSigningResolver.swift:30-43`, `IPHONE11_6_22H390_RUNBOOK.md:131-145`).
3. **Critical operational difference from `palera1n` rootless on full reboot:** Unlike `palera1n` rootless (which leaves the SSV untouched so a full reboot returns cleanly to stock iOS), Liter8 provisions modified userland binaries onto `/dev/disk1s1` (`/sbin/launchd` weak-loading `/usr/lib/lhook` via `--reclaim-metadata` because `22H390` `/sbin/launchd` has only 16 bytes of slack per `device/launchdhook/patch_launchd.py:42-46` and `device/sshrd_provision.sh:2606-2614`, patched `coreauthd`, `ctkd`, `mobileactivationd`, `lockdownd`, `remotepairingdeviced`, `Setup.app`, `/usr/local/bin/l8reboot`, and a patched `launchd.plist` with `com.jbboot` and `com.liter8.ddi-services` per [`device/README.md`](../../device/README.md#L18-L68)) and relies on SSV/data-protection kernel bypasses (`KernelPanicResolver.swift:19-24`). Consequently, a full/panic reboot on a Liter8-provisioned `d331pap` is expected not to fall back cleanly to stock iOS until re-tethered via DFU + RP2350 + `liter8 fw boot` (stock-boot failure mode **UNVERIFIED** on both `n104` and `d331`, `docs/runs/UNTETHERED_RUNBOOK.md:379-389`).
4. **Actionable "bootchainless" userspace-reboot path inside Liter8 (`RB2_USERREBOOT`):** Liter8 already includes `/usr/local/bin/l8reboot` (`device/reboot/l8reboot.c`), `/var/jb/usr/bin/l8reboot`, and `liter8 fw userspace-reboot [--check]` (`scripts/device_userspace_reboot.py`), built around:
   - `/sbin/launchd` weak-loading `/usr/lib/lhook` (with `--reclaim-metadata` on `22H390`), `lhook_session.h` (`kern.bootsessionuuid` check in `/var/jb/.lhook_enabled`), and `l8reboot` unlinking `.lhook_enabled` before calling `reboot3(RB2_USERREBOOT)` so `com.jbboot` (`jbboot.sh` -> `l8boot`) re-enables injection after SpringBoard settles;
   - `device/patch_watchdogd_job.py:50-53`, which already treats `"com.apple.unblock"` as optional for iOS 18 (`22H390`) while stripping `LaunchEvents`, `KeepAlive`, and `_PanicOnCrash` from `watchdogd` in `launchd.plist`.
   - Note that runtime observations of `l8boot`/`lhook` SpringBoard behavior (`device/launchdhook/lhook.c:486-495`), `jbboot.sh` System `/bin` inventory (`device/boot/jbboot.sh:13-18`), `watchdogd` crash loops (`docs/runs/IOS_27_24A446_PAIRING_AND_WATCHDOG.md:16-57`), and `launchctl` compatibility (`device/launchctl/README.md:56-66`) were all **measured on n104, UNVERIFIED on d331**.

---

## Gaps

- **No completed `d331pap` / `d331ap` (`iPhone11,6` / `iPhone11,4`, `22H390`) device run exists yet (`docs/runs/IPHONE11_6_22H390_RUNBOOK.md:10,85-145`, `fixtures/22H390/README.md:212`):**
  1. **SEP shim on A12 (`kernel-sep` / `kernel-sep-silence`):** 29 / 7 records pinned on `xnu-11417` (`_didTimeout` and PRNG-reseed gate measured absent), not yet recorded as exercised on A12 hardware in `docs/runs/` (the runbook's UNVERIFIED list predates the maintainer's `--with-sep` run).
  2. **Valeria `tbz #0` predicate (`kernel-valeria`, `_state=0x48`):** derived on `xnu-11417`, never evaluated against a live `IOUSBDeviceInterface` client; selector-8 dispatch trace unclosed (`IPHONE11_6_22H390_RUNBOOK.md:99-105`, `IPHONE11_4_IOS18_PORT_DESIGN.md:186`).
  3. **IM4P compression flag & restore/iBEC chain:** `preservesIM4PCompression: true` is set in `IPSWManifest.swift:936` after hardware evidence showed d331 iBoot refuses uncompressed iBEC (`IPHONE11_4_IOS18_PORT_DESIGN.md:177-179,186`), while `IPHONE11_6_22H390_RUNBOOK.md:106-112` retains the earlier unverified `false` flag warning and the `kernel restore` / `RestoreKernelCache` failure in restore-cfw (`IPHONE11_4_IOS18_PORT_DESIGN.md:180-185`) remains unbisected on hardware.
  4. **Launchd `--reclaim-metadata` load-command shape:** `22H390` `/sbin/launchd` (`16` bytes slack -> drops `LC_FUNCTION_STARTS` + `LC_DATA_IN_CODE`) has been exercised only on a synthetic Mach-O in `Tests/launchd-patch-tests.py` (`IPHONE11_6_22H390_RUNBOOK.md:113-122`).
  5. **Summit OLED display-init path:** Both `bootPlan` arrays are empty (`IPSWManifest.swift:934-935`); panel may stay dark even on a healthy SSH boot (`IPHONE11_6_22H390_RUNBOOK.md:123-130`).
  6. **Missing code-signing relaxation in `boot-jit` (`kernel-codesign-invalid` absent):** Processes rewriting signed pages (e.g., ElleKit `MSHookFunction`) are expected to die with `CODESIGNING / Invalid page`, and ad-hoc `/usr/local/bin/l8reboot` execution under PPL + `kernel-ppl-trust-cache` / `StaticTrustCache` is unverified on `22H390` (`IPHONE11_6_22H390_RUNBOOK.md:131-145`).
  7. **RP2350 DFU repeatability on `iPhone11,6`:** One DFU pwn succeeded; the 3-consecutive-pass bar was waived and remains unmeasured (`IPHONE11_4_IOS18_PORT_DESIGN.md:177`).
- **n104-measured runtime behaviors UNVERIFIED on d331 and unverified userspace reboot:**
  - `E07` `launchctl reboot userspace` black-screen/USB-dead failure (`docs/aks-research/E07-passcode-milestone-recon.md:170-173`) — **measured on n104, UNVERIFIED on d331**.
  - `jbboot.sh` `/bin` inventory (`cat df ls ps sh` verified on `24A5390f`, `device/boot/jbboot.sh:13-18`), `l8boot`/`lhook` behavior (`lhook.c:486-495`), `personaalloc` / `persona 99` behavior, `watchdogd` runtime behavior, and `device/launchctl/README.md` `24A435` subcommands — all **measured on n104, UNVERIFIED on d331**.
  - `l8reboot` (`reboot3(RB2_USERREBOOT)`) acceptance by iOS 18.7.12 `launchd`, `com.jbboot`/`Dropbear`/`pfwatch`/`personaalloc` re-run across `RB2_USERREBOOT`, and `kern.bootsessionuuid` constancy across `RB2_USERREBOOT` on `22H390` hardware remain **UNVERIFIED**.
- **No verified A12/A13 software DFU re-trigger:** As documented in Section 3.2, `AAPL,dfu`, `iofid`, and `mobile_gestalt` BootROM triggers remain **UNVERIFIED** with no public primary source, and USB DFU exploitation still requires external RP2350 PIO host hardware.
- **Closed-source Apple boot and userland internals:** Exact iOS 18.7.12 (`22H390`) `SecureROM`, `LLB`, `iBoot 11881.140.96`, `PPL` (`PMAP_CS`), and `launchd` binary internals (and closed-source `checkra1n` `Loader.app`) cannot be cited from public source repos and remain **UNVERIFIED** except where observed directly in public XNU or Liter8 device-run/resolver records.
