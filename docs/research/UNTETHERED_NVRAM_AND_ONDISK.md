# Semi-Tethered Boot via On-Device NVRAM/`boot-args` and On-Disk Boot Artifacts (`iPhone11,6` / `d331pap`, A12 T8020, `22H390`)

Research note assessing whether persistent NVRAM environment variables (`boot-args`, `com.apple.System.boot-nonce`), on-disk Preboot/System boot artifacts, or jailbreak-style semi-tethered/semi-untethered flows can eliminate or alter Liter8's tethered `usbliter8` pwn DFU boot requirement on a production **iPhone XS Max (`iPhone11,6` / `d331pap`, A12 / `t8020`, chip `0x8020`, board `0x1A`) on iOS 18.7.12 (`22H390`, kernel `xnu-11417.140.69.706.66~1`, iBoot `11881.140.96`)** (with sibling `iPhone11,4` / `d331ap`, board `0x0A`, sharing the IPSW/kernel/rootfs, and validated `iPhone12,1` / `n104ap` iOS 27 contrasted as reference). Profile state is **`.experimental` in `DeviceWorkflowRegistry`; the maintainer reports `iPhone11,6` / `d331pap` on `22H390` as hardware-tested on `main` (erase restore, normal boot, reboot, and `--with-sep` live SEPOS/activation/iCloud), but no device-run record exists under `docs/runs/` yet and `iPhone11,4` / `d331ap` remains unconfirmed** ([`Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L963`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L963), [`docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L10-L16`](../runs/IPHONE11_6_22H390_RUNBOOK.md#L10-L16)).

---

## 1. Persistent iBoot Environment Variables, NVRAM Archiving, and `boot-args` Filtering

### 1.1 NVRAM storage, bank syncing, and partitioning in XNU and `system_cmds`

Across boots, XNU does not read `boot-args` directly from flash on its own; iBoot reads flash NVRAM, constructs DeviceTree `/chosen` properties (`nvram-bank-size`, `nvram-proxy-data`), and forwards the kernel command line inside `boot_args.CommandLine` ([`apple-oss-distributions/xnu` `pexpert/arm/pe_bootargs.c#L7-L12`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/pexpert/arm/pe_bootargs.c#L7-L12)). XNU reconstructs its in-memory NVRAM state from `/chosen/nvram-proxy-data` and writes updates back via `IONVRAMV3Handler`:

- **Proxy handoff & release cleanup** ([`apple-oss-distributions/xnu` `iokit/Kernel/IONVRAM.cpp#L1476-L1531`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IONVRAM.cpp#L1476-L1531)):
  ```cpp
  entry = IORegistryEntry::fromPath("/chosen", gIODTPlane);
  require(entry != nullptr, skip);
  prop = entry->copyProperty(bankSizeKey);
  ...
  prop = entry->copyProperty(proxyDataKey);
  ...
  if (IONVRAMV3Handler::isValidImage(image, size)) {
      _format = IONVRAMV3Handler::init(this, image, size);
  ...
  #if defined(RELEASE)
  if (entry != nullptr) {
      entry->removeProperty(proxyDataKey);
  }
  #endif
  ```
- **Bank erasure, generation increment, and sync** ([`apple-oss-distributions/xnu` `iokit/Kernel/IONVRAMV3Handler.cpp#L1282-L1354`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IONVRAMV3Handler.cpp#L1282-L1354)):
  ```cpp
  uint32_t next_bank = (_currentBank + 1) % _bankCount;
  ...
  ret = _nvramController->select(next_bank);
  ret = _nvramController->eraseBank();
  ...
  _generation += 1;
  newStoreHeader.generation = _generation;
  ...
  ret = _nvramController->write(0, block, _bankSize);
  _nvramController->sync();
  ```
- **Userspace `nvram` tool and forced sync**: XNU rate-limits ordinary `syncInternal(true)` calls ([`IONVRAM.cpp#L1573-L1593`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IONVRAM.cpp#L1573-L1593)) unless `sync()` (`ForceSyncNow`) runs. In Apple's `system_cmds`, `nvram` operates on `IODeviceTree:/options` (`gOptionsRef`) or `IOService:/options/options-system` (`-z`, internal builds only), and calls `NVRamSyncNow()` best-effort after writes ([`apple-oss-distributions/system_cmds` `nvram/nvram.c#L118`](https://github.com/apple-oss-distributions/system_cmds/blob/408bba7453608006b89772db185defbac8fe2fd0/nvram/nvram.c#L118), [`#L251-L261`](https://github.com/apple-oss-distributions/system_cmds/blob/408bba7453608006b89772db185defbac8fe2fd0/nvram/nvram.c#L251-L261), [`#L719-L722`](https://github.com/apple-oss-distributions/system_cmds/blob/408bba7453608006b89772db185defbac8fe2fd0/nvram/nvram.c#L719-L722)).
- **`nvram.com.apple.Boot` / userspace daemon archiving — `UNVERIFIED`**: No public GitHub primary source was found in `apple-oss-distributions/xnu` or `apple-oss-distributions/system_cmds` referencing `"nvram.com.apple.Boot"`, an iOS `nvramd` daemon, or filesystem-backed NVRAM archiving (`nvram.plist`). Any specifics of Apple's closed-source iOS userspace/MobileSoftwareUpdate NVRAM archiving format are therefore **UNVERIFIED**.

### 1.2 System region routing, `"boot-args"` permissions, and production-fused filtering

In XNU, variables are partitioned between the common Apple GUID (`gAppleNVRAMGuid`) and the system region (`gAppleSystemVariableGuid`) when a system NVRAM region is active:

- **`IONVRAMSystemVariableList`** ([`apple-oss-distributions/xnu` `iokit/IOKit/IOKitKeysPrivate.h#L170-L190`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/IOKit/IOKitKeysPrivate.h#L170-L190)) includes both `"boot-args"` (`#L174`) and `"com.apple.System.boot-nonce"` (`#L178`):
  ```c
  #define IONVRAMSystemVariableList "allow-root-hash-mismatch", \
                                "auto-boot", \
                                ...
                                "boot-args", \
                                ...
                                "com.apple.System.boot-nonce", \
  ```
- **`translateGUID` and `verifyPermission`** ([`IONVRAM.cpp#L545-L572`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IONVRAM.cpp#L545-L572), [`#L661-L697`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IONVRAM.cpp#L661-L697)): If `systemActive` is true and `variableInAllowList(variableName)` matches, `translateGUID` maps the variable to `gAppleSystemVariableGuid`. Notably, in `gVariablePermissions` ([`IONVRAM.cpp#L308-L355`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IONVRAM.cpp#L308-L355)), `"boot-args"` is not given a `KernelOnly` entry (unlike `"com.apple.System.boot-nonce"` at `#L334`), falling through to `{nullptr, {.Bits.FullAccess = 1}}` at `#L354`, and `verifyPermission` still permits entitled/admin writes to allowlisted system variables while logging a `DEBUG_ERROR` if unentitled for `gAppleSystemVariableGuid` (`#L684-L687`).

Even if `"boot-args"` is stored in XNU NVRAM (or injected in iBEC), **stock production-fused devices filter or ignore privileged boot arguments in both iBoot and XNU**:

1. **iBoot environment whitelist / shadowed-write restrictions (observed in iBoot patchfinders; Apple iBoot source itself is closed / `UNVERIFIED`)**:
   - `dayt0n/kairos` patches three separate NVRAM enforcement functions in 64-bit iBoot (`setenvWhitelist` and `envWhitelist` anchored around `"debug-uarts"`, plus the `"com.apple.System."` check function) to force `MOV X0, #0; RET` ([`dayt0n/kairos` `newpatch.c#L512-L586`](https://github.com/dayt0n/kairos/blob/e3fb437c5f20630eff99c30871f1460b0fd6406b/newpatch.c#L512-L586)).
   - `palera1n/liboffsetfinder64` documents the same split in Stage 2 iBoot, including `Blocked shadowed write to variable` on development builds and the `debug-uarts` / `com.apple.System.` whitelist tables on release builds ([`palera1n/liboffsetfinder64` `src/ibootpatchfinder64_base.cpp#L636-L738`](https://github.com/palera1n/liboffsetfinder64/blob/7ebc30f9df49d955665efe68e6e2657566e84b11/src/ibootpatchfinder64_base.cpp#L636-L738)):
     ```cpp
     if(stage1) {
         debug("iBootStage1 detected, not patching nvram");
         return patches;
     }
     ...
     loc_t nvram_set_var_str = findstr("Blocked shadowed write to variable", false);
     ```
   - `AsahiLinux/docs` documents the Apple Silicon `boot-args` model: NVRAM `boot-args` is `"Possibly filtered by the boot policy"` ([`AsahiLinux/docs` `docs/fw/nvram.md#L22`](https://github.com/AsahiLinux/docs/blob/91f1406b16b0cd0d2ff9c08d9f3cabc041b33e47/docs/fw/nvram.md#L22)), and Apple Silicon Macs require `LocalPolicy` metadata flag `sip3` (`boot-args filtering disabled`), editable only via SEP in `1TR` (`boot mode == 1`), to stop boot policy from stripping filtered `boot-args` ([`docs/fw/boot.md#L46`](https://github.com/AsahiLinux/docs/blob/91f1406b16b0cd0d2ff9c08d9f3cabc041b33e47/docs/fw/boot.md#L46), [`#L82-L88`](https://github.com/AsahiLinux/docs/blob/91f1406b16b0cd0d2ff9c08d9f3cabc041b33e47/docs/fw/boot.md#L82-L88)). Note: iPhones do not expose `1TR` SEP LocalPolicy editing, and the exact per-token allowlist table inside stock iOS 18.7.12 (`22H390`, `iBoot-11881.140.96.700.4`) is **UNVERIFIED** without iBoot source/reverse-engineering.
2. **XNU production-fuse (`debug-enabled`) gating of debug/CS boot-args**:
   - XNU's `PE_init_platform` copies `/chosen/debug-enabled` from DeviceTree into `debug_enabled` ([`apple-oss-distributions/xnu` `pexpert/arm/pe_init.c#L471-L488`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/pexpert/arm/pe_init.c#L471-L488)), and `PE_i_can_has_debugger` explicitly documents that production-fused silicon does not enable it ([`pe_init.c#L605-L627`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/pexpert/arm/pe_init.c#L605-L627)):
     ```c
     /*
      * This routine will return 1 if you are running on a device with a variant
      * of iBoot that allows debugging. This is typically not the case on production
      * fused parts (even when running development variants of iBoot).
      */
     uint32_t
     PE_i_can_has_debugger(uint32_t *debug_flags)
     ```
   - Code-signing disablement (`cs_enforcement_disable`) is gated on `PE_i_can_has_debugger(NULL) != 0` in `cs_init` ([`apple-oss-distributions/xnu` `bsd/kern/kern_cs.c#L166-L176`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_cs.c#L166-L176)), and SIP/unauthenticated-root flags (`CSR_ALLOW_UNAUTHENTICATED_ROOT`) come from `/chosen/asmb` `lp-sip0` / `lp-sip1` rather than NVRAM `boot-args` ([`bsd/kern/kern_csr.c#L189-L228`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_csr.c#L189-L228)).
   - Even if `-v` or a filtered argument were written to NVRAM, stock production iBoot (`RELEASE`) drops unauthorized variables/tokens and boots with `debug-enabled == 0`. That is also why `palera1n` uses an in-memory KPF/iBoot patch setting `debug-enabled = 1` ([`palera1n/PongoOS` `checkra1n/kpf/main.c#L2679`](https://github.com/palera1n/PongoOS/blob/e98323f8a09abd80fc4cbcd74dee023b91a1ec22/checkra1n/kpf/main.c#L2679), [`palera1n/iBoot64Patcher` `src/main.cpp#L74-L93`](https://github.com/palera1n/iBoot64Patcher/blob/6baacc8376e0c0f5c3064311a4bf9750e12fcf3b/src/main.cpp#L74-L93)), and why Liter8 passes `boot-args` transiently per boot via patched iBSS ([`IBSSBootArgsResolver.swift`](../../Sources/Liter8Core/Resolvers/iBoot/IBSSBootArgsResolver.swift#L46)) and — in `--fresh-ticket` / `boot-rd` mode — host `setenv boot-args ...` on iBEC immediately before `bootx` ([`scripts/device_boot.py#L618-L637`](../../scripts/device_boot.py#L618-L637), mirroring [`libimobiledevice/idevicerestore` `src/recovery.c#L510-L523`](https://github.com/libimobiledevice/idevicerestore/blob/1e04e19a4d3832cfadd3aaaefdba1531fa212b27/src/recovery.c#L510-L523)) rather than relying on NVRAM persistence. Note that on `d331`, `IBECRestoreResolver` omits the iBEC boot-argument record ([`IBSSModeResolvers.swift#L120-L127`](../../Sources/Liter8Core/Resolvers/iBoot/IBSSModeResolvers.swift#L120-L127)), and [`docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L185`](../plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L185) flags that pre-signed schema-1 `fw boot` (`staging is None` in `device_boot.py`) sends `bootx` without calling `setenv boot-args` at runtime (**UNVERIFIED** on `d331` hardware whether iBSS-baked arguments suffice without runtime `setenv` on `d331` `iBoot-11881.140.96`).

---

## 2. `ApNonce` / `com.apple.System.boot-nonce` Generator Caching and A12+ Entanglement

### 2.1 `com.apple.System.boot-nonce` kernel restriction and unlock patterns

In XNU, `"com.apple.System.boot-nonce"` (and `"nonce-seeds"`) are marked `.p.Bits.KernelOnly = 1` ([`IONVRAM.cpp#L334-L337`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IONVRAM.cpp#L334-L337)), meaning `verifyPermission` rejects any userspace write unless `current_task() == kernel_task`.

Jailbreaks have historically unlocked or bypassed this restriction in kernel memory:
- **Pre-iOS 14 `OFVar` / `IODTNVRAM` vtable unlock**: `Siguza/PhoenixNonce` documents patching `OFVar.perm` from `kOFVarPermKernelOnly` (`3`) to `kOFVarPermRootOnly` (`0`) ([`Siguza/PhoenixNonce` `PhoenixNonce/nvpatch.m#L33-L47`](https://github.com/Siguza/PhoenixNonce/blob/65bb98fd6e23d08fa73aabcf675c76108858a1a1/PhoenixNonce/nvpatch.m#L33-L47)); `pwn20wndstuff/Undecimus` clones the `IODTNVRAM` vtable (with PAC signing under `arm64e`) so `getOFVariablePerm` jumps to `searchNVRAMProperty` (`false` / `0`) ([`pwn20wndstuff/Undecimus` `Undecimus/source/unlocknvram.c#L24-L90`](https://github.com/pwn20wndstuff/Undecimus/blob/53ba03f796ef1ad0a1896f4488dbce31d9e5f377/Undecimus/source/unlocknvram.c#L24-L90)); and `checkra1n/PongoOS` clears `kOFVariablePermKernelOnly` (`0x3 -> 0x0`) on iOS <= 14.1 and patches the inline byte-by-byte `"boot-nonce"` blacklist comparison starting in iOS 14.2 ([`checkra1n/PongoOS` `checkra1n/kpf/main.c#L950-L1045`](https://github.com/checkra1n/PongoOS/blob/4c9b7541629234147fcc778f0ce4162482aaccef/checkra1n/kpf/main.c#L950-L1045), [`shellcode.S#L199-L205`](https://github.com/checkra1n/PongoOS/blob/4c9b7541629234147fcc778f0ce4162482aaccef/checkra1n/kpf/shellcode.S#L199-L205)):
  ```asm
  // Just check for kOFVariablePermKernelOnly (0x3) and turn it into kOFVariablePermRootOnly (0x0).
  cmp w0, 0x3
  csel w0, wzr, w0, eq
  ret
  ```
- **Direct `of_dict` modification + `AppleMobileApNonce`**: `0x7ff/dimentio` writes `"com.apple.System.boot-nonce"` in kernel `IODTNVRAM` `of_dict` by bypassing userspace permission checks, calls `kIONVRAMSyncNowPropertyKey` / `kIONVRAMForceSyncNowPropertyKey`, and invokes `AppleMobileApNonce` userclient selectors `0xC9` (clear) and `0xC8` (generate) ([`0x7ff/dimentio` `libdimentio.c#L49-L51`](https://github.com/0x7ff/dimentio/blob/7ffffffb4ebfcdbc46ab5e8f1becc0599a05711d/libdimentio.c#L49-L51), [`#L1103-L1125`](https://github.com/0x7ff/dimentio/blob/7ffffffb4ebfcdbc46ab5e8f1becc0599a05711d/libdimentio.c#L1103-L1125), [`#L1281-L1302`](https://github.com/0x7ff/dimentio/blob/7ffffffb4ebfcdbc46ab5e8f1becc0599a05711d/libdimentio.c#L1281-L1302)).

### 2.2 A12+ (`arm64e`, starting with A12 / `t8020`) hardware nonce entanglement

Prior to A12 (`t1sz_boot == 0`, non-`arm64e`), the 32-byte (or 20-byte SHA-1) `ApNonce` was computed directly as `SHA-384(generator)` truncated to 32 bytes. Starting on A12+ (`arm64e`, `t1sz_boot != 0`), SecureROM/iBoot **entangle** the 64-bit generator stored in `com.apple.System.boot-nonce` with a hardware UID-derived key (`0x8A3`) before hashing:

- **`0x7ff/dimentio`** ([`0x7ff/dimentio` `libdimentio.c#L1232-L1278`](https://github.com/0x7ff/dimentio/blob/7ffffffb4ebfcdbc46ab5e8f1becc0599a05711d/libdimentio.c#L1232-L1278)):
  ```c
  uint64_t buf[] = { 0, nonce };
  ...
  if(t1sz_boot == 0) {
      CC_SHA384(&nonce, sizeof(nonce), nonce_d);
  } else if((aes_serv = IOServiceGetMatchingService(kIOMasterPortDefault, IOServiceMatching("IOAESAccelerator"))) != IO_OBJECT_NULL) {
  ...
      if(key.generated == 1 && key.key_id == 0x8A3 && key.key_sz == 8 * kCCKeySizeAES128) {
          if(CCCrypt(kCCEncrypt, kCCAlgorithmAES128, 0, key.val, kCCKeySizeAES128, NULL, buf, sizeof(buf), buf, sizeof(buf), &out_sz) == kCCSuccess && out_sz == sizeof(buf)) {
              CC_SHA384(buf, sizeof(buf), nonce_d);
          }
          break;
      }
  }
  ...
  return MIN(nonce_d_sz, 32);
  ```
- **`Cryptiiiic/x8A4`** confirms the same `0x8A3` calculation for `ApNonce` on `arm64e` ([`Cryptiiiic/x8A4` `x8A4.c#L1074-L1118`](https://github.com/Cryptiiiic/x8A4/blob/99a79f70bc7c90b7bbfcd87b469481581ca43162/x8A4.c#L1074-L1118)) and additionally uses `IOAESAccelerator` special key `0x8A4` on iOS 16+ (Darwin 22.0.0+) for `nonce-seeds` / Cryptex boot seed derivation ([`x8A4.c#L763-L819`](https://github.com/Cryptiiiic/x8A4/blob/99a79f70bc7c90b7bbfcd87b469481581ca43162/x8A4.c#L763-L819)).

Because `0x8A3` is hardware-generated per SoC (derived from the chip's UID key, unavailable off-device), an arbitrary generator `0x1111...` cannot predict the resulting `ApNonce` without first querying the live device's `IOAESAccelerator` or observing `NONC:` in DFU/Recovery.

### 2.3 Generator consumption, caching across SecureROM/iBSS/iBEC, and Liter8's behavior

In normal recovery/DFU handoffs, iBoot consumes `com.apple.System.boot-nonce` when computing the next boot's nonce and caches the resulting `ApNonce` in hardware/MMIO registers for the duration of the boot session, or rotates it on stage handoff:

- **`liboffsetfinder64` fresh-nonce patch** disables regeneration around `com.apple.System.boot-nonce` in Stage 2 iBoot so it keeps the cached nonce ([`palera1n/liboffsetfinder64` `src/ibootpatchfinder64_base.cpp#L801-L839`](https://github.com/palera1n/liboffsetfinder64/blob/7ebc30f9df49d955665efe68e6e2657566e84b11/src/ibootpatchfinder64_base.cpp#L801-L839)).
- **Liter8's `IBECRestoreResolver` and `d331pap` (`22H390`) iBEC differences:** On `n104ap` and `d331pap`, Liter8 resolves the unique MMIO nonce-cache check (`TBNZ W8, #1` targeting the two-word cached nonce load) and forces an unconditional `B` to reuse the nonce already cached before iBEC instead of invoking the generator ([`Sources/Liter8Core/Resolvers/iBoot/IBSSModeResolvers.swift#L92-L130`](../../Sources/Liter8Core/Resolvers/iBoot/IBSSModeResolvers.swift#L92-L130)). However, on `d331`, `ibec-restore` emits **3 records instead of `n104` `24A435`'s 6** because redirecting iBEC's boot-args format pointer was measured fatal on `d331` hardware (`IBSSModeResolvers.swift:120-127`, [`fixtures/22H390/README.md#L97-L101`](../../fixtures/22H390/README.md#L97-L101)), and `d331pap` requires `preservesIM4PCompression: true` (`LZFSE`) because `d331` iBoot refuses uncompressed re-encoded iBEC ([`Sources/Liter8Core/Firmware/IPSWManifest.swift#L131-L133`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L131-L133), [`#L936`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L936), [`docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L177-L179`](../plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L177-L179); commit `d90e5e9` temporarily kept shipped iBEC via `patchesRestoreIBEC: false`, and commit `8c1007b` re-enabled `patchesRestoreIBEC: true` alongside `ApSecurityDomain` integer TSS fixing).
- **Unpatched / rotating iBEC & fresh ticket re-minting on `d331pap`:** As [`scripts/device_boot.py#L581-L595`](../../scripts/device_boot.py#L581-L595) documents (`"an iBEC without the cached-nonce patch can rotate NONC on handoff"`), if `iBEC` rotates `NONC:` upon entering recovery, Liter8 reads `NONC:` after sending `iBEC`, re-mints the `ApImg4Ticket` (`IM4M` with `BNCH`) for remaining stages when `read_ap_nonce` changes, and verifies exact `BNCH` equality (`IMG4Signing.assertNonce`) right before `bootx` ([`scripts/device_boot.py#L581-L622`](../../scripts/device_boot.py#L581-L622), [`Sources/Liter8Core/Firmware/IMG4Signing.swift#L101-L115`](../../Sources/Liter8Core/Firmware/IMG4Signing.swift#L101-L115)). On `iPhone11,6` (`22H390`), [`docs/plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L183-L184`](../plans/IPHONE11_4_IOS18_PORT_DESIGN.md#L183-L184) recorded hardware evidence that pre-signing SSHRD with an earlier `apticket.im4m` failed because the device generated a different `NONC` across boots, motivating `fw boot-rd`'s fresh-ticket architecture.
- **Internal SecureROM/iBoot hardware cache registers:** Exact internal SecureROM/`iBoot 11881.140.96` MMIO register names and clearing triggers on A12 (`t8020`) across cold boot vs. warm reset (beyond the branch observed by `IBECRestoreResolver` and `IONVRAMV3Handler::handleEphDM` notes at [`IONVRAMV3Handler.cpp#L669-L672`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IONVRAMV3Handler.cpp#L669-L672)) are closed-source and **UNVERIFIED**.

Crucially, even if a generator *were* persisted in NVRAM on a production A12 (`iPhone11,6` / `d331pap`) device, a matching `ApNonce` / `IM4M` only allows loading **Apple-signed, hash-unchanged** images (for a currently TSS-signed build such as `22H390` while open, or a previously saved matching SHSH2 blob). It does **not** permit stock SecureROM or `iBoot 11881.140.96` to execute patched `iBSS`, `iBEC`, `DeviceTree`, or `kernelcache` (Section 4).

---

## 3. Semi-Tethered / Semi-Untethered Stock Boot vs On-Disk System Modifications

### 3.1 How Dopamine, palera1n, unc0ver, and AltStore handle stock reboots

| Flow | Where JB files live | Sealed System / RootFS state | Behavior on reboot without PC / JB app | Primary source evidence |
| --- | --- | --- | --- | --- |
| **Dopamine** (rootless, iOS 15–16) | `/private/preboot/<boot_manifest_hash>/dopamine-<rand6>/procursus` (`basebin`, `.fakelib`) | Sealed SSV snapshot untouched; `fakelib` & `launchdhook.dylib` injected in memory / runtime bind-mount + trustcache upload | Boots **clean stock iOS** from the sealed SSV snapshot; user re-opens Dopamine app after reboot | [`opa334/Dopamine` `DOEnvironmentManager.m#L89-L151`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/Application/Dopamine/Jailbreak/DOEnvironmentManager.m#L89-L151), [`DOJailbreaker.m#L410-L463`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/Application/Dopamine/Jailbreak/DOJailbreaker.m#L410-L463) |
| **palera1n rootless** (checkm8, arm64) | Preboot / `jbinit` (`fakedyld`) mounts rootfs read-only, uses kernel patches at boot | Real `/System` SSV snapshot **never modified or renamed** | Boots **clean stock iOS** if booted normally without Mac `palera1n` | [`palera1n/palera1n` `docs/palera1n.1#L30-L49`](https://github.com/palera1n/palera1n/blob/3ba32c40dbd90b9bcff1a71b5f9ee26c3388b0ad/docs/palera1n.1#L30-L49), [`palera1n/jbinit` `mountroot.c#L22-L67`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/fakedyld/main/mountroot.c#L22-L67) |
| **palera1n fakefs** (rootful on iOS 15+) | Separate duplicated APFS volume (`pinfo_p->rootdev`) | Original SSV volume (`realfs`) left untouched; `kpf_apfs_patches` explicitly disables `apfs_patch_rename` when `have_ssv` (`"This patch must not be applied to iOS 15+ because it means people can recovery loop their devices by renaming the snapshot"`) | Boots **clean stock iOS** from the untouched sealed snapshot if Mac is absent | [`palera1n/PongoOS` `checkra1n/kpf/main.c#L1291-L1323`](https://github.com/palera1n/PongoOS/blob/e98323f8a09abd80fc4cbcd74dee023b91a1ec22/checkra1n/kpf/main.c#L1291-L1323), [`palera1n/jbinit` `mountroot.c#L28-L55`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/fakedyld/main/mountroot.c#L28-L55) |
| **unc0ver** (pre-SSV iOS 11–14) | Snapshot renamed to `orig-fs`, `/` remounted `rw` (`mount("apfs", "/", MNT_UPDATE, ...)`), rootfs modified in place | Pre-SSV model (no cryptographic SSV seal panic on iOS 11–14); requires explicit RootFS restore (`orig-fs`) to return to stock rootfs | Boots with modified `/` unless `orig-fs` is restored (breaks if SSV is enabled, as `palera1n` notes above) | [`pwn20wndstuff/Undecimus` `jailbreak.m#L586-L654`](https://github.com/pwn20wndstuff/Undecimus/blob/53ba03f796ef1ad0a1896f4488dbce31d9e5f377/Undecimus/source/jailbreak.m#L586-L654), [`#L724`](https://github.com/pwn20wndstuff/Undecimus/blob/53ba03f796ef1ad0a1896f4488dbce31d9e5f377/Undecimus/source/jailbreak.m#L724) |
| **AltStore / AltDaemon** (IPA signing) | User IPA + provisioning profiles in `/var/MobileDevice/ProvisioningProfiles` installed via `LSApplicationWorkspace` | Zero System volume changes; relies on user Apple ID development certificate signing + background audio refresh or `AltDaemon` | Keeps the semi-untethered app launchable after stock reboots (within 7-day / 1-year cert validity); does not touch kernel or system daemons | [`altstoreio/AltStore` `ResignAppOperation.swift#L46-L70`](https://github.com/altstoreio/AltStore/blob/56854e66fef2eac32dad88dcbad1dc131d430e60/AltStore/Operations/ResignAppOperation.swift#L46-L70), [`AppManager.swift#L15`](https://github.com/altstoreio/AltStore/blob/56854e66fef2eac32dad88dcbad1dc131d430e60/AltDaemon/AppManager.swift#L15), [`#L38-L48`](https://github.com/altstoreio/AltStore/blob/56854e66fef2eac32dad88dcbad1dc131d430e60/AltDaemon/AppManager.swift#L38-L48), [`BackgroundTaskManager.swift#L49-L83`](https://github.com/altstoreio/AltStore/blob/56854e66fef2eac32dad88dcbad1dc131d430e60/AltStore/Components/BackgroundTaskManager.swift#L49-L83) |

All stock-boot-capable semi-tethered/semi-untethered designs share one invariant: **the stock sealed System volume (`SSV`) and `/System/Library/xpc/launchd.plist` + `.sig` remain unmodified**, or else a separate APFS volume is mounted only when the jailbreak bootloader runs. Even if an app like AltStore keeps a user-mode binary signed on Data, an app cannot run custom kernel/PPL code without an on-device kernel + PPL exploit chain (absent on iOS 18.7.12 `22H390`, where Dopamine ends at 18.7.1).

### 3.2 Liter8's on-disk System and launchd-cache state vs. stock boot on `22H390` (`UNVERIFIED` on device)

By contrast, Liter8 mounts the live System partition (`/dev/disk1s1`) read-write from SSHRD (`mount_apfs /dev/disk1s1 /mnt1`, `mount -u -o rw /dev/disk1s1` in [`device/sshrd_provision.sh#L263-L266`](../../device/sshrd_provision.sh#L263-L266)) and modifies sealed System-volume files directly. On `22H390` (`d331pap`), `fw provision` additionally enforces four measured rootfs guards (`launchd` `e2323c09…`, cache `e1a88838…`, 628 daemons, 58 Setup controllers at [`Sources/Liter8Core/Firmware/IPSWManifest.swift#L929-L932`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L929-L932), vs. `n104ap` `24A446` 729 daemons / 66 Setup controllers at [`#L486-L489`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L486-L489)):

1. **Modified `launchd.plist` with stock detached `.sig`:** `device/sshrd_provision.sh` installs `com.dropbear`, `com.jbboot`, and `com.liter8.ddi-services` into `/System/Library/xpc/launchd.plist` and mitigates `watchdogd` ([`device/sshrd_provision.sh#L2589-L2625`](../../device/sshrd_provision.sh#L2589-L2625), [`device/patch_launchd_cache.py#L10-L39`](../../device/patch_launchd_cache.py#L10-L39); on `22H390`, [`device/patch_watchdogd_job.py#L50-L53`](../../device/patch_watchdogd_job.py#L50-L53) treats `"com.apple.unblock"` as optional because iOS 18 lacks it). As `patch_launchd_cache.py#L12-L35` documents, `/usr/libexec/launchd_cache_loader` normally checks the detached `/System/Library/xpc/launchd.plist.sig` (`Attached signature to file, checking ...`) and rejects tampering unless `launchd_unsecure_cache=1` is present in `boot-args` (`Using unsecure cache: /System/Library/xpc/launchd.plist`).
2. **Patched & ad-hoc re-signed System binaries (including `--reclaim-metadata` on `launchd`) and weak-loaded dylibs:** Provisioning modifies `/sbin/launchd` (weak-loading `/usr/lib/lhook` — on `22H390`, stock `/sbin/launchd` has only **16 bytes** of load-command slack for a 40-byte command vs. 48 bytes on iOS 27 `n104`, so [`device/launchdhook/patch_launchd.py#L40-L49`](../../device/launchdhook/patch_launchd.py#L40-L49), [`#L183-L222`](../../device/launchdhook/patch_launchd.py#L183-L222), [`device/fetch_payloads.sh#L316-L324`](../../device/fetch_payloads.sh#L316-L324), and [`device/sshrd_provision.sh#L2606-L2614`](../../device/sshrd_provision.sh#L2606-L2614) run with `--reclaim-metadata`, dropping `LC_FUNCTION_STARTS` and `LC_DATA_IN_CODE` and compacting the command block before `resign_pagehashes.py`), `/Applications/Setup.app/Setup` (`sshrd_provision.sh#L328-L380`), `coreauthd`, `mobileactivationd`, `ctkd`, `lockdownd` (`l8pair.dylib`), `remotepairingdeviced` (`l8remotepairing.dylib`), `wifid` (`l8wifi.dylib`), `CommCenter`, `securityd`, and `trustd` (`l8trustd.dylib`), plus installs Dropbear, `/bin/sh`, `sftp-server`, `l8boot`, `/usr/local/bin/l8reboot` ([`device/sshrd_provision.sh#L1769-L1836`](../../device/sshrd_provision.sh#L1769-L1836)), `ddiwatch`, `personaalloc`, `pfwatch`, and `sbextissue` on `/mnt1` ([`device/README.md#L18-L45`](../../device/README.md#L18-L45)).
3. **Kernel SSV & PPL/`StaticTrustCache` dependencies on `22H390` (vs. TXM on `n104`):** Normal tethered boots patch out four SSV/data-protection panic sites (`"Failed to find the root snapshot"`, `"root volume seal is broken"`, `"rootvp not authenticated after mounting"`, `"unencrypted data volume is not allowed"` in [`Sources/Liter8Core/Resolvers/Kernel/KernelPanicResolver.swift#L19-L24`](../../Sources/Liter8Core/Resolvers/Kernel/KernelPanicResolver.swift#L19-L24)). Unlike `n104` (which applies `txm-boot-permissive` and sends `RestoreTrustCache`), `22H390` has **no TXM** (`has_txm() == False`) and instead uses **PPL (`PMAP_CS`)** trust-cache and restricted-entitlements patches (`KernelPPLTrustCacheResolver` + `KernelPPLRestrictedEntitlementsResolver`, [`FirmwareProfile.swift#L140-L152`](../../Sources/Liter8Core/Profiles/FirmwareProfile.swift#L140-L152)) paired with `StaticTrustCache` on normal boot (`normalBootUsesStaticTrustCache: true`, [`IPSWManifest.swift#L937`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L937)), while `boot-jit` carries **no `kernel-codesign-invalid` relaxation** on `xnu-11417` ([`KernelCodeSigningResolver.swift#L30-L43`](../../Sources/Liter8Core/Resolvers/Kernel/KernelCodeSigningResolver.swift#L30-L43)).

**What happens on a stock reboot (`UNVERIFIED` on both `n104` and `d331`):** No `d331pap` device has completed provisioning or a normal boot yet ([`docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L10`](../runs/IPHONE11_6_22H390_RUNBOOK.md#L10)), and even on `n104` no stock-boot run log exists in `docs/runs/` ([`docs/runs/UNTETHERED_RUNBOOK.md#L379-L389`](../runs/UNTETHERED_RUNBOOK.md#L379-L389)). Based on the observed code above, stock `22H390` iOS lacks:
- kernel SSV seal bypasses (`KernelPanicResolver`), meaning APFS SSV seal/root-snapshot checks are expected to panic (`"root volume seal is broken"` / `"Failed to find the root snapshot"`) or force recovery;
- PPL loaded-trust-cache acceptance (`KernelPPLTrustCacheResolver`) + AMFI trust-cache acceptance (`KernelAMFIResolver`) for modified/ad-hoc-signed System binaries (`Setup`, `/sbin/launchd`, `/usr/local/bin/*`, `/usr/lib/lhook`, etc.);
- `launchd_unsecure_cache=1` (filtered/absent without patched iBSS + `setenv boot-args`), causing `/usr/libexec/launchd_cache_loader` to verify `/System/Library/xpc/launchd.plist` against the unmatched `.sig` if PID 1 ever reached userland.

---

## 4. Why Production A12 (`iPhone11,6` / `d331pap`) Cannot Boot Patched On-Disk Artifacts via Stock SecureROM / LLB / iBoot

On a production-fused A12 (`iPhone11,6` / `d331pap`, `CPRO=1`, `CSEC=1`, hardware `ECID`, `CHIP=0x8020`, `BORD=0x1A`), storing patched `iBSS`, `iBEC`, or `kernelcache` binaries on disk (for example in Preboot) cannot achieve a semi-tethered or untethered boot through the stock boot chain, because every stage enforces **Image4 (`IMG4`) cryptographic chain-of-trust verification** anchored in mask ROM (`SecureROM`).

### 4.1 Boot chain and Image4 verification mechanics

As documented in `AsahiLinux/docs` ([`docs/fw/boot.md#L9-L65`](https://github.com/AsahiLinux/docs/blob/91f1406b16b0cd0d2ff9c08d9f3cabc041b33e47/docs/fw/boot.md#L9-L65)) and `NyanSatan/Virtual-iBoot-Fun` ([`README.md#L54-L76`](https://github.com/NyanSatan/Virtual-iBoot-Fun/blob/5838fcb348f8dfec5b0489cf80c66e9b15d169f2/README.md#L54-L76)), stock cold boot on A12 `22H390` runs without an SPTM/TXM stage:

```
SecureROM (immutable SoC ROM) -> LLB / iBoot1 (NOR) -> iBoot2 / iBoot 11881.140.96 (Preboot) -> DeviceTree + StaticTrustCache + KernelCache (xnu-11417 + PPL) (Preboot)
```
*(By contrast, A13 iOS 27 `n104ap` adds `SPTM + TXM` alongside `DeviceTree + TrustCache + KernelCache`.)*

At each handoff, the verifier parses an `IMG4` containing an `IM4P` payload and an `IM4M` manifest (`xerub/img4lib` [`libvfs/vfs_img4.c#L1213-L1278`](https://github.com/xerub/img4lib/blob/69772c72f3c08f021ec9fa4c386f2b3df60a38b7/libvfs/vfs_img4.c#L1213-L1278), `tihmstar/img4tool` [`img4tool/img4tool.cpp#L1185-L1275`](https://github.com/tihmstar/img4tool/blob/126199b4e25d93949649f4d9a82c8526b2fa372e/img4tool/img4tool.cpp#L1185-L1275), [`#L1587-L1639`](https://github.com/tihmstar/img4tool/blob/126199b4e25d93949649f4d9a82c8526b2fa372e/img4tool/img4tool.cpp#L1587-L1639)):

1. **Certificate chain rooted in SecureROM/iBoot**: `img4_verify_signature_with_chain` pins `certChain[0]` to Apple's embedded `ROOT_CA_CERTIFICATE`, verifies the RSA certificate chain (requiring `Apple Secure Boot Certification Authority`), and verifies the RSA signature over the manifest body `theset` ([`vfs_img4.c#L226`](https://github.com/xerub/img4lib/blob/69772c72f3c08f021ec9fa4c386f2b3df60a38b7/libvfs/vfs_img4.c#L226), [`#L412-L435`](https://github.com/xerub/img4lib/blob/69772c72f3c08f021ec9fa4c386f2b3df60a38b7/libvfs/vfs_img4.c#L412-L435), [`#L538-L550`](https://github.com/xerub/img4lib/blob/69772c72f3c08f021ec9fa4c386f2b3df60a38b7/libvfs/vfs_img4.c#L538-L550), [`#L1213-L1221`](https://github.com/xerub/img4lib/blob/69772c72f3c08f021ec9fa4c386f2b3df60a38b7/libvfs/vfs_img4.c#L1213-L1221); `img4tool::isIM4MSignatureValid` uses `EVP_DigestVerify*` with SHA-1 or SHA-384 at [`img4tool.cpp#L1587-L1629`](https://github.com/tihmstar/img4tool/blob/126199b4e25d93949649f4d9a82c8526b2fa372e/img4tool/img4tool.cpp#L1587-L1629)).
2. **Manifest hardware/policy bindings (`MANP`)**: `image4_validate_property_callback` checks `BNCH` (matching `ApNonce`), `BORD` (Board ID), `CHIP` (Chip ID), `ECID`, `CPRO` (production mode), `CSEC` (effective security mode), `SDOM` (security domain), and `CEPO` (`>= SEPO` anti-rollback epoch) ([`vfs_img4.c#L1340-L1385`](https://github.com/xerub/img4lib/blob/69772c72f3c08f021ec9fa4c386f2b3df60a38b7/libvfs/vfs_img4.c#L1340-L1385)).
3. **Payload object digest binding (`MANB` -> `OBJP` -> `DGST`)**: For the requested component tag (`illb`, `ibot`, `ibss`, `ibec`, `krnl`, `trst`, etc.), the manifest embeds `DGST` (`TSGD`), which must equal the hash of the `IM4P` payload (`checkData('DGST', ...)` in [`vfs_img4.c#L1386-L1393`](https://github.com/xerub/img4lib/blob/69772c72f3c08f021ec9fa4c386f2b3df60a38b7/libvfs/vfs_img4.c#L1386-L1393); `img4tool::isIM4PValidForIM4M` checking SHA-1/SHA-384 in [`img4tool.cpp#L1208-L1275`](https://github.com/tihmstar/img4tool/blob/126199b4e25d93949649f4d9a82c8526b2fa372e/img4tool/img4tool.cpp#L1208-L1275)).

### 4.2 Why Preboot patching alone fails

- Any modification to `iBSS`, `iBEC`, `DeviceTree`, or `kernelcache` changes the `IM4P`'s SHA-384 digest, invalidating `DGST` inside any Apple-signed `IM4M`.
- Apple TSS (`gs.apple.com`) only signs manifests covering official Apple-built `DGST` digests, bound to `ECID`/`BNCH`/`CPRO=1`; `IMG4Signing.create` embeds a device TSS ticket without forging signatures ([`Sources/Liter8Core/Firmware/IMG4Signing.swift#L4-L38`](../../Sources/Liter8Core/Firmware/IMG4Signing.swift#L4-L38)).
- To ignore `DGST`/signature mismatches, SecureROM and every subsequent bootloader stage would need their Image4 validation callbacks patched in execution memory — e.g., `liboffsetfinder64::get_sigcheck_patch` forcing `img4interposercallback` to return `0` ([`palera1n/liboffsetfinder64` `src/ibootpatchfinder64_iOS14.cpp#L36-L88`](https://github.com/palera1n/liboffsetfinder64/blob/7ebc30f9df49d955665efe68e6e2657566e84b11/src/ibootpatchfinder64_iOS14.cpp#L36-L88), [`palera1n/iBoot64Patcher` `src/main.cpp#L128-L136`](https://github.com/palera1n/iBoot64Patcher/blob/6baacc8376e0c0f5c3064311a4bf9750e12fcf3b/src/main.cpp#L128-L136)), `Virtual-iBoot-Fun`'s `MOV X0, #0; RET` in `image4_validate_property_callback` ([`NyanSatan/Virtual-iBoot-Fun` `README.md#L57-L62`](https://github.com/NyanSatan/Virtual-iBoot-Fun/blob/5838fcb348f8dfec5b0489cf80c66e9b15d169f2/README.md#L57-L62)), or Liter8's `IBSSValidateResolver` (`stackCanary` callback epilogue shape on `iBoot-11881.140.96`, [`Sources/Liter8Core/Resolvers/iBoot/IBSSValidateResolver.swift#L13-L65`](../../Sources/Liter8Core/Resolvers/iBoot/IBSSValidateResolver.swift#L13-L65)).
- On a production A12 (`iPhone11,6` / `d331pap`) without an active host-side BootROM exploit (`usbliter8` over USB DFU), **stock SecureROM cannot be patched before loading LLB, and LLB/iBoot are themselves Image4-verified**, so stock cold boot unconditionally rejects patched on-disk images in Preboot or NOR (`UNVERIFIED` as to whether any separate persistent hardware/LLB vulnerability exists on A12 — none is present in Liter8).

---

## Relevance to Liter8 (`iPhone11,6` / `d331pap`, A12 T8020, `22H390`)

Profile `iphone11,6-d331pap-22H390` is **`.experimental` in `DeviceWorkflowRegistry`; the maintainer reports `iPhone11,6` / `d331pap` on `22H390` as hardware-tested on `main` (erase restore, normal boot, reboot, and `--with-sep` live SEPOS/activation/iCloud), but no device-run record exists under `docs/runs/` yet and `iPhone11,4` / `d331ap` remains unconfirmed** (`IPSWManifest.swift#L919-L940`).

1. **Tethered `usbliter8` DFU boot cannot be bypassed by NVRAM or Preboot files:** On production A12 (`iPhone11,6` / `d331pap`, `22H390`), persistent NVRAM `boot-args` cannot enable `cs_enforcement_disable` (`PE_i_can_has_debugger` == `0`), cannot disable SSV seal enforcement (`KernelPanicResolver`), cannot disable PPL checks (`kernel-ppl-trust-cache` / `kernel-ppl-restricted-entitlements`), and cannot pass `launchd_unsecure_cache=1` reliably past stock production `iBoot 11881.140.96` filtering without patched iBSS from pwn DFU. Likewise, patched `Kernelcache` / `DeviceTree` / `StaticTrustCache` on Preboot would be rejected by stock LLB/iBoot Image4 `DGST` verification (Section 4).
2. **`d331pap` (`22H390`) container, trust-cache, and `launchd` differences vs. `n104ap` (`iOS 27`):**
   - `d331pap` preserves LZFSE compression (`preservesIM4PCompression: true`, `IPSWManifest.swift#L936`) vs. uncompressed IM4P on `n104`, sends `StaticTrustCache` (`trst`) on normal boot (`normalBootUsesStaticTrustCache: true`, `#L937`) vs. `RestoreTrustCache` on `n104`, omits SPTM/TXM/PMP (`optionalPassthroughFirmware: ["Ap,SecurePageTableMonitor", "PMP"]`, `#L938`), and carries **no** `kernel-codesign-invalid` relaxation in `boot-jit` (`KernelCodeSigningResolver.swift#L30-L43`).
   - Provisioning `/sbin/launchd` on `22H390` (`e2323c09…`) requires `--reclaim-metadata` (`patch_launchd.py#L40-L49`) because `22H390` leaves only 16 bytes of load-command slack vs. 48 bytes on `n104`.
3. **Stock-boot recovery / fallback is expected to be blocked by System-volume mutations (`UNVERIFIED` on hardware):** Unlike Dopamine (which stops at iOS 18.7.1) or palera1n rootless (arm64 only), Liter8's `device/sshrd_provision.sh` patches `/System/Library/xpc/launchd.plist` (leaving `.sig` invalid without `launchd_unsecure_cache=1`), `/sbin/launchd`, `Setup`, and System daemons directly on `/dev/disk1s1` (Section 3.2). Stock iOS cannot boot cleanly off a Liter8-provisioned System volume without restoring pristine System binaries and a valid signed `launchd.plist` (exact failure behavior **UNVERIFIED** on both `n104` and `d331`).
4. **Fresh-ticket Boot + `IBECRestoreResolver` architecture on `d331pap`:** Pairing `usbliter8` pwn DFU (`fw boot --fresh-ticket` / `fw boot-rd`) with per-boot `NONC:` querying (`device_boot.py`), `IMG4Signing` `BNCH`-matched tickets, `IBSSBootArgsResolver`, and `setenv boot-args` handles A12 `0x8A3` nonce entanglement and production NVRAM filtering, addressing the stale-`apticket.im4m` failure recorded on `d331pap` (`IPHONE11_4_IOS18_PORT_DESIGN.md#L183`). Note that `device_boot.py` sends `setenv boot-args` only in `--fresh-ticket` / `boot-rd` mode (unverified whether pre-signed schema-1 `fw boot` without `setenv` works on `d331`), and `IBECRestoreResolver` emits 3 records on `d331` vs. 6 on `n104` (`IBSSModeResolvers.swift#L120-L127`, `fixtures/22H390/README.md#L97-L101`).

---

## Gaps

- **No `d331pap` / `d331ap` (`iPhone11,6` / `iPhone11,4`, `22H390`) device has completed a normal boot, SSHRD provisioning, or erase restore yet (`docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L10,L85-L145`):**
  - **Launchd `--reclaim-metadata` shape:** exercised only on a synthetic Mach-O in `Tests/launchd-patch-tests.py` (`IPHONE11_6_22H390_RUNBOOK.md#L113-L122`).
  - **IM4P compression & iBEC/restore kernel behavior:** `preservesIM4PCompression: true` resolved the uncompressed-iBEC refusal (`IPHONE11_4_IOS18_PORT_DESIGN.md#L177-L179,L186`), while the `IPHONE11_6_22H390_RUNBOOK.md#L106-L112` compression flag warning, the `22`-record `RestoreKernelCache` erase-restore failure (`IPHONE11_4_IOS18_PORT_DESIGN.md#L180-L185`), and whether pre-signed schema-1 `fw boot` without `setenv boot-args` works on `d331` `iBEC` (`#L185`) remain **UNVERIFIED**.
  - **Remaining d331 hardware unknowns:** SEP shim (`kernel-sep` / `kernel-sep-silence`), Valeria `tbz #0` predicate (`_state=0x48` & unclosed selector-8 trace), Summit OLED empty display `bootPlan`, missing `kernel-codesign-invalid` relaxation in `boot-jit`, and RP2350 DFU repeatability on `iPhone11,6` (`IPHONE11_6_22H390_RUNBOOK.md#L85-L145`, `IPHONE11_4_IOS18_PORT_DESIGN.md#L177,L186`).
- **`UNVERIFIED` — Closed-source iOS 18.7.12 (`22H390`, `iBoot 11881.140.96`) `boot-args` allowlist & `nvramd`/`nvram.com.apple.Boot`:** Apple does not publish iBoot source or userspace NVRAM archiving daemons (`nvramd` / `nvram.plist` / `nvram.com.apple.Boot`), so exact production-fused filter lists on `iBoot 11881.140.96` beyond XNU `IONVRAM`/`pe_init`/`kern_cs` and iBoot patchfinder reversals remain **UNVERIFIED**.
- **`UNVERIFIED` — A12 (`t8020`) SecureROM/`iBoot 11881.140.96` internal `ApNonce` MMIO cache clearing across all reset paths:** While `IBECRestoreResolver.swift` identifies iBEC's cached-nonce `TBNZ W8, #1` path and `dimentio`/`x8A4` document `0x8A3`/`0x8A4` entanglement from XNU/kexts, exact hardware/BootROM register clearing behavior on A12 across arbitrary warm/cold resets is **UNVERIFIED**.
- **`UNVERIFIED` — Exact failure mode of booting stock iOS on a Liter8-provisioned device:** Neither `n104` nor `d331` has a recorded stock-boot test from a provisioned System volume (`docs/runs/UNTETHERED_RUNBOOK.md#L379-L389`), so whether a cold boot without the Mac panics first in APFS SSV seal verification (`root volume seal is broken` / `root-snapshot`), enters recovery mode, or fails later in `PPL` / `launchd_cache_loader` is **UNVERIFIED**.
- **`UNVERIFIED` — Cryptex1 `0x8A4` / `nonce-seeds` role on iOS 18.7.12 (`22H390`) A12 boots:** While `Cryptiiiic/x8A4` documents `0x8A4` / `nonce-seeds` derivation for Cryptex nonces on iOS 16+ (`Darwin 22+`), whether `22H390` on `d331pap` reads `nonce-seeds` during tethered or stock boots (beyond the `0x8A3`-entangled `ApNonce` observed in recovery) is **UNVERIFIED**.
- **`UNVERIFIED` — Hardware non-booting checks on `IBootProductionStatusResolver` / `usbliter8ctl demote`:** `docs/design/BASEBAND_AND_CELLULAR.md#L205-L237` documents that the firmware-patched demotion path does not boot on a production-fused part (`CPFM:03`, **measured on n104, UNVERIFIED on d331**), while persistent hardware demotion via `usbliter8ctl demote` remains unmeasured on SEP, AMFI, and Secure Boot on `d331pap`.
