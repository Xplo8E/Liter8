# Hybrid iOS 27 (24B156) on 22H390: Wi-Fi (`AppleBCMWLAN`) Crash & Bluetooth Firmware Root Cause

Date: 2026-12-19  
Target: `iPhone11,6` (`d331pap`), `22H390` kernel (`kernelcache.release.iphone11.bin`) + `24B156` (`141-09290-223.dmg` + DriverKit/Cryptex DSC)

---

## 1. Executive Summary

1. **P0 Wi-Fi Crash (`com.apple.DriverKit-AppleBCMWLAN` `EXC_BAD_ACCESS` at `0x0`, `en0` missing):**
   - `24B156` `AppleBCMWLANLogger::initWithDriverAndOptions` crashes at `+0x1d92d8` (`ldr x16, [x0]`) when `CCPipe::withOwnerNameCapacity` returns `NULL`.
   - `24B156` `CoreCaptureDriverKit` (`CCPipe::initWithOwnerNameCapacity`) creates a 19-key `CCLogPipe` property dictionary that includes the iOS 27 property key **`"UnifiedPolicy"`** and submits it to kernel `CCIOService::CCSetProperties`.
   - `22H390` kernel `com.apple.driver.corecapture` (`CCSetPropertiesValidate` / `CCIOServiceValidatorInit`) only knows an **18-key** `CCLogPipe` allowlist (`mov w2, #0x12`, missing `"UnifiedPolicy"`), so it tears down the pipe and returns `kIOReturnError` (`0xe00002bc`).
   - Added [`KernelHybridCoreCaptureResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelHybridCoreCaptureResolver.swift) + unit/fixture tests in [`KernelHybridCoreCaptureResolverTests.swift`](../../Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridCoreCaptureResolverTests.swift) to allow unknown forward-compat keys through `CCSetPropertiesValidate` Loop 1 & Loop 2 while keeping `CCIOServiceObjType` and `kOSBooleanTrue` blocked-key checks intact.

2. **Wi-Fi DriverKit Bundle Firmware & `PlatformConfig` Gap (`bcm4377` / `geniek`):**
   - `24B156` (iPhone 11 / A13+) `com.apple.DriverKit-AppleBCMWLAN.dext` ships only `C-4378__s-{A1,B0,B1}` and `{hei,tala}-PlatformConfig.plist`; it omits `Firmware/C-4377__s-{B1,B2}` and `PlatformConfig/iOS/{aladdink,geniek}-PlatformConfig.plist` needed by `d331pap` (`module-instance = "geniek"`, `compatible = "wlan-pcie,bcm4377"`).
   - Swapping in the `22H390` `AppleBCMWLAN` Mach-O executable breaks linking (30 of 1,563 imported symbols absent from `24B156` DriverKit DSC).
   - Instead, keeping the `24B156` dext executable (`Info.plist`, `_CodeSignature/CodeResources` — whose `files`/`files2` dicts are both empty — and `C-4378` assets) and overlaying the `144` missing `22H390` Wi-Fi files passes all `144/144` `IOFileValidationRequestImageVerify` bound-SHA-256 checks embedded inside the `24B156` dext binary.

3. **P1 Bluetooth Firmware Gap (`bluetoothd[418]`: `Unable to get firmware image file buffer`):**
   - `24B156` `bluetoothd` only selects Broadcom (`pci14e4,5fa0`) firmware via `AppleOLYHAL`'s `HWIdentifiers` property (the `IOName` fallback at `0x100577f40` handles MediaTek `pci14c3` `792b`/`793b` only).
   - `AppleBCMWLAN.dext` (`publishHWIdentifiers`) populates `"HWIdentifiers"` on `AppleOLYHAL` once Wi-Fi brings up the chip and parses OTP + DeviceTree `module-instance` — no DeviceTree patch is required.
   - `24B156` `/usr/share/firmware/bluetooth/` contains only 16 `BCM4378B1_*` (`Hei`/`Tala`) files and **0** `BCM4377B2_*` (`Aladdin`/`Genie`) files. Overlaying the 16 `22H390` `BCM4377B2_*` files (4 `.bin` + 12 `.ptb`) alongside the Wi-Fi CoreCapture/dext fixes supplies the exact calibration and firmware images `bluetoothd` searches for.

4. **Overlay Automation:**
   - Implemented [`scripts/hybrid_wireless_overlay.py`](../../scripts/hybrid_wireless_overlay.py) (`collect`, `stage`, `apply`, `verify`, plus Track-E-compatible `build_wireless_donor_files`) and unit tests [`Tests/test_hybrid_wireless_overlay.py`](../../Tests/test_hybrid_wireless_overlay.py).

---

## 2. Primary-Source Crash & Disassembly Analysis (P0 Wi-Fi)

### 2.1 Live Crash Evidence (`bcmwlan.ips`)

From `scratch/apple_logo_diag/bcmwlan.ips` (`24B156`, `pid 130`):

- **Faulting thread (`id: 1607`, queue `AppleBCMWLANBusInterfacePCIe-Default`):**
  - `EXC_BAD_ACCESS (SIGSEGV)` / `KERN_INVALID_ADDRESS at 0x0000000000000000` (`x0 = 0x0`, `far = 0x0`).
  - Backtrace frames `0..3`:
    - `0`: `AppleBCMWLANLogger::initWithDriverAndOptions(AppleBCMWLANBusInterface*, AppleBCMWLANLoggerOptions*, IODispatchQueue*) + 464` (`+0x1d92d8`)
    - `1`: `AppleBCMWLANLogger::withDriverAndOptions(...) + 188`
    - `2`: `AppleBCMWLANBusInterface::initDebug() + 320`
    - `3`: `AppleBCMWLANBusInterface::Start_Impl(IOService*) + 68`
- **Concurrent thread (`id: 1608`, queue `CCIOService-Default`):**
  - `CCLogPipe::freeResources() + 288` <- `CCLogPipe::free() + 56` <- `CCIOService::Stop_Impl(IOService*) + 268`

### 2.2 `24B156` `AppleBCMWLAN` & `CoreCaptureDriverKit`

Disassembly of `24B156` `/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/com.apple.DriverKit-AppleBCMWLAN`:

- **`AppleBCMWLANLogger::initWithDriverAndOptions`** (`0x1001d92a0..0x1001d92e8`):
  ```arm64
  0x1001d92b4: bl    CCPipe::withOwnerNameCapacity(IOService*, char const*, char const*, CCPipeOptions const*, IODispatchQueue*)
  0x1001d92c4: bl    OSMetaClassBase::safeMetaCast(OSMetaClassBase const*, OSMetaClass const*)
  0x1001d92cc: str   x0, [x8, #0x8]
  0x1001d92d4: str   x0, [x8, #0x18]
  0x1001d92d8: ldr   x16, [x0]            ; <-- SIGSEGV here when x0 == NULL
  ```
- **`AppleBCMWLANBusInterface::initDebug()`** (`0x1000b14a8..0x1000b14c8`):
  ```arm64
  0x1000b14a8: bl    AppleBCMWLANLogger::withDriverAndOptions(...)
  0x1000b14b0: str   x0, [x8, #0x58]      ; fLogger = ret
  0x1000b14bc: cmp   x8, #0
  0x1000b14c0: mov   w8, #0x2bc
  0x1000b14c4: movk  w8, #0xe000, lsl #16 ; 0xe00002bc = kIOReturnError
  0x1000b14c8: csel  w0, w8, wzr, eq      ; fails Start_Impl if fLogger == NULL
  ```
  Even if the `ldr x16, [x0]` dereference were skipped in userland, `initDebug()` still returns `0xe00002bc` whenever `withDriverAndOptions` returns `NULL`.

- In `24B156` DriverKit DSC (`CoreCaptureDriverKit`), `CCPipe::initWithOwnerNameCapacity` (`0x180a8dd28`) attaches to `"WiFiDKCoreCapture"`, constructs an `OSDictionary` of **19 keys** (adding **`"UnifiedPolicy"`** at `0x180a8e894`), and calls kernel `CCIOService::CCSetProperties`. When the kernel returns an error, `CCPipe` tears down (`CCLogPipe::free`) and returns `NULL`.

### 2.3 `22H390` vs `24B156` Kernel `com.apple.driver.corecapture`

Inspecting extracted `com.apple.driver.corecapture` from both kernels:

- **`22H390` `CCIOServiceValidatorInit` (`CCSetPropertiesValidate` at file offset `0x30e9c50`, VA `0xfffffff00a0edc50`):**
  - Allocates the `CCLogPipe` allowlist `OSDictionary` with `mov w2, #0x12` (**18** keys; `"UnifiedPolicy"` is absent from the entire `22H390` kernelcache). Value for every allowed key is `kOSBooleanFalse`.
  - **Loop 1 (`0x30e9f44..0x30e9fe0`, VA `0xfffffff00a0edf44..0xfffffff00a0edfe0`):** Iterates caller keys (`x20`); looks up each key in `allowlist` via `vtable[0x130]` (`mov x17, #0x130; blraa`) and `safeMetaCast(..., OSBoolean)`:
    - `0x30e9fb8` (`0xb4000160`): `cbz x0, 0x30e9fe4` — when `key` (`"UnifiedPolicy"`) is missing from the 18-key allowlist, jumps directly to `"%s:%d Invalid key:|%s|"` (`CCSetPropertiesValidateCCObject`) / `"%s:%d Invalid Key in Dictionary"`, releases the iterator, and returns error (`0xe0000001`), never reaching Loop 2.
    - When `key` is found, `0x30e9fcc..0x30e9fe0` calls `OSBoolean::getValue()` (`[x16, #0x80]!`) and branches back via `0x30e9fe0` (`0x34fffb20`: `cbz w0, 0x30e9f44`) to continue iterating.
  - **Loop 2 (`0x30ea0c0..0x30ea1bc`):** Iterates `(key, value)` pairs and calls `CCSetPropertiesValidateCCObject` (`vtable[0xc0]`). Failed validations increment `wFail` (`w26`) via `eor w8, w0, #1; add w26, w26, w8` (`0x30ea188..0x30ea18c`), and after releasing the iterator (`0x30ea1b8`), `0x30ea1bc` executes:
    ```arm64
    0x30ea1bc: 3400017a  cbz   w26, 0x30ea1e8   ; jump to mov w25, #0 (kIOReturnSuccess)
    ... logs "%s Dictionary has %d entries [%d succeeded %d failed]\n"
    0x30ea1dc: 52805799  mov   w25, #0x2bc
    0x30ea1e0: 72bc0019  movk  w25, #0xe000, lsl #16
    0x30ea1e4: 14000002  b     0x30ea1ec
    0x30ea1e8: 52800019  mov   w25, #0
    ```
- **`24B156` `CCIOServiceValidatorInit` (`0xfffffff00a0f0860`):**
  - Expanded ONLY the `CCLogPipe` allowlist from `0x12` (18) to **`0x13` (19)** by appending `"UnifiedPolicy"` (`0x6098`); `CCDataPipe` (`0xc` = 12) and `CCCapture` (`0x2` = 2) are unchanged.
- **`22H390` `CCSetProperties_Impl` (`0xfffffff00a10ea80`):**
  - Only parses keys explicitly known to `22H390` `corecapture`; extra keys passed validation are ignored cleanly.

### 2.4 Semantic Kernel Fix (`KernelHybridCoreCaptureResolver`)

Implemented in [`Sources/Liter8Core/Resolvers/Kernel/KernelHybridCoreCaptureResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelHybridCoreCaptureResolver.swift):

1. Precondition fails closed if `"UnifiedPolicy\0"` already exists anywhere in the kernel image.
2. Uniquely locates `CCSetPropertiesValidate` via `ADRP+ADD` xrefs to `"CCSetPropertiesValidate\0"`, `"CCSetPropertiesValidateCCObject\0"`, and `"%s Dictionary has %d entries [%d succeeded %d failed]\n\0"`.
3. Emits two unique-offset `PatchRecord`s (without touching `CCIOServiceObjType` checks `5001..5003`, `kOSBooleanTrue` blocked-key checks, or iterator cleanup):
   - `kernel.hybrid-corecapture.allow-unknown-allowlist-key` (`0x30e9fb8` on `22H390`): `cbz x0, 0x30e9fe4` (`0xb4000160`) -> `cbz x0, 0x30e9f44` (`0xb4fffc60`, continues Loop 1 when a key is not in `22H390`'s allowlist).
   - `kernel.hybrid-corecapture.accept-unvalidated-key-count` (`0x30ea1bc` on `22H390`): `cbz w26, 0x30ea1e8` (`0x3400017a`) -> `b 0x30ea1e8` (`0x1400000b`, returns `kIOReturnSuccess` after iterator release).

---

## 3. Wi-Fi Dext Firmware, DeviceTree & `IOFileValidation` Compatibility

### 3.1 `d331pap` DeviceTree vs Donor Bundle Comparison

From `DeviceTree.d331pap.dt.canonical.json`:
- `/arm-io/wlan`: `module-instance = "geniek"`
- `/arm-io/apcie/pci-bridge2/bluetooth-pcie`: `compatible = "wlan-pcie,bcm4377", "wlan-pcie,bcm"`

Comparison of `System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext`:

| Component | `22H390` Boot Rootfs | `24B156` Donor Rootfs |
| --- | --- | --- |
| Mach-O dext executable | Imports 1,563 symbols (`30` missing in `24B156` DK DSC) | `SHA256 34a26799...99ec14be`, matches `IOPCIMatch = 0x400014e4&0xf000ffff` |
| `_CodeSignature/CodeResources` | `files = {}`, `files2 = {}` | `files = {}`, `files2 = {}` (`^Firmware/` & `^PlatformConfig/` not sealed here) |
| `Firmware/` | `C-4377__s-B1` (100 files, incl. `perf/`), `C-4377__s-B2` (42 files) | `C-4378__s-A1`, `C-4378__s-B0`, `C-4378__s-B1` only |
| `PlatformConfig/iOS/` | `aladdink-PlatformConfig.plist`, `geniek-PlatformConfig.plist` | `hei-PlatformConfig.plist`, `tala-PlatformConfig.plist` only |

### 3.2 `IOFileValidationRequestImageVerify` Bound-SHA Verification

Disassembly of `IOFileValidation` in `24B156` DriverKit DSC shows `sha256ComposeBound` computes 64-byte `(key_sha, bound_sha)` records for dext-relative paths (`"Firmware/..."`, `"PlatformConfig/..."`):

```text
key_sha   = SHA256(utf8(dext_relpath))
bound_sha = SHA256(be64(len(payload)) || key_sha || payload)
```

Running `scripts/hybrid_wireless_overlay.py collect` directly against the `22H390` DMG and the `24B156` `com.apple.DriverKit-AppleBCMWLAN` Mach-O binary (`34a26799cc76c8b49fc159bf65e0d6b083db57d41d9037af4152f4ac99ec14be`) verified **144 / 144** `22H390` Wi-Fi files (`100` in `C-4377__s-B1` + `42` in `C-4377__s-B2` + `2` `PlatformConfig/iOS/*.plist`) match embedded unique 64-byte records inside the `24B156` dext binary.

---

## 4. Bluetooth (`bluetoothd`) & `AppleOLYHAL` `HWIdentifiers` Root Cause (P1)

1. **Live device state & syslog (`syslog.txt`):**
   - `bluetoothd` loops logging `No HWIdentifiers property. Retrying...` and faults with `Unable to get firmware image file buffer`.
   - Live IORegistry shows `bluetooth-pcie@0,1` (`pci14e4,5fa0`, `wlan-pcie,bcm4377`) -> `AppleConvergedPCI` -> `AppleBluetoothModule` -> `AppleConvergedIPCOLYBTControl`, while `AppleOLYHAL` has `FilesDB = {}` and no `HWIdentifiers` property.
2. **Disassembly of `24B156` `/usr/sbin/bluetoothd` (`0x1005774f0..0x1005784b0`):**
   - Primary path queries `AppleOLYHAL` for `"HWIdentifiers"` (`C`, `P`, `V`, `s`) and matches regex `.*(%@).*(%@).*._(%@).*(%@)_.*(%@)` across `/usr/share/firmware/bluetooth/`.
   - Fallback path on missing `HWIdentifiers` (`0x100577f40`) inspects `IOName`, explicitly handles MediaTek `pci14c3` (`792b` / `793b`), and contains no Broadcom `5fa0` / `4377` fallback branch (`"5fa0"` has 0 hits in `bluetoothd`).
3. **Origin of `AppleOLYHAL` `"HWIdentifiers"`:**
   - Strings & `OLYHALDriverKit` call sites inside `24B156` `AppleBCMWLAN.dext` (`publishHWIdentifiers`, `parseOTP`, `module-instance_M-%s`, `publishHWIdentifiers_block_invoke`, `"Unable to setProperty() on OLYHAL"` around `0x301c50..0x301e60`) show `AppleBCMWLAN.dext` dynamically publishes `"HWIdentifiers"` onto `AppleOLYHAL` after probing PCIe, parsing OTP, and reading DeviceTree `module-instance`.
   - `22H390` kernel `AppleOLYHAL` (`0x504a6d`) receives and caches `"HWIdentifiers"` (`"Updating property cache for '%s'"`).
4. **Missing `/usr/share/firmware/bluetooth/` assets:**
   - `24B156` `/usr/share/firmware/bluetooth/` contains 16 `BCM4378B1_*` files and 0 `BCM4377B2_*` files.
   - `22H390` `/usr/share/firmware/bluetooth/` provides all 16 `BCM4377B2_*` files (4 `.bin` + 12 `.ptb` across `Aladdin`/`Genie` and `MUR`/`USI` / `K_JP`/`K_NA`/`K_R`), all handled cleanly by [`scripts/hybrid_wireless_overlay.py`](../../scripts/hybrid_wireless_overlay.py).

---

## 5. Verification Summary

### Observed Passes (Host, Unit Tests, Exact `22H390` Kernel & DMGs)
- **`swift test -c release --filter KernelHybridCoreCaptureResolverTests`** (`exit=0`):
  - `4` executed, `0` failures, `0` skipped (`0.352s`).
  - Covers clean resolution, idempotent re-resolution & `.alreadyApplied` guard checks on synthetic kernels, fail-closed checks on `"UnifiedPolicy"` present / missing anchors / duplicate functions / unexpected Loop 2 branch, plus real `22H390` `kernelcache.release.iphone11.bin` (`SHA256 181893658858bf8a66d2bc60a54da70eb9f7324b1ddbd07295e178b0d9674782`, `58,114,048` bytes).
- **`python3 -m unittest -v Tests/test_hybrid_wireless_overlay.py`** (`exit=0`):
  - `5` executed, `0` failures (`0.062s`).
  - Covers collection, staging dry-run (`--check`), atomic staging, applying to `24B156` rootfs without clobbering `Info.plist`/`_CodeSignature`/`C-4378`/`BCM4378B1_*`, idempotent re-apply, `IOFileValidation` bound-SHA corruption detection, missing key digest rejection, symlink/missing-`.ptb`/reserved-path/traversal rejection, and CLI exit codes.
- **Exact `22H390` + `24B156` DMG verification** (`hybrid_wireless_overlay.py collect`, `exit=0`):
  - Collected `160` files (`28,132,759` bytes): `142` Wi-Fi `C-4377__s-{B1,B2}` firmware files, `2` Wi-Fi `PlatformConfig/iOS/{aladdink,geniek}-PlatformConfig.plist` files, `16` Bluetooth `BCM4377B2_*` files (`4` `.bin` + `12` `.ptb`).
  - Verified `144 / 144` Wi-Fi files against `24B156` `com.apple.DriverKit-AppleBCMWLAN` `IOFileValidation` bound-SHA tables.

### Unverified Scope (Requires Coordinator Integration & Hardware Reboot)
- Wiring `KernelHybridCoreCaptureResolver` into `KernelBootHybridSEPResolver` / `KernelBootHybridResolver` (`Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift`) and updating exact record counts in `ReleaseFixtureTests` are pending `@coordinator`.
- Merging [`scripts/hybrid_wireless_overlay.py`](../../scripts/hybrid_wireless_overlay.py) into Track E's rootfs/bundle staging & transplant script (`hybrid_rootfs.py` / `sshrd_hybrid_transplant.sh`) is pending `@deploy-integration`.
- **On-device runtime behavior is UNVERIFIED on live hardware**:
  1. Watch for `CCPipe::initWithOwnerNameCapacity` returning non-NULL and `AppleBCMWLANLogger` completing `Start_Impl`, bringing up `en0` and publishing `"HWIdentifiers"` onto `AppleOLYHAL` (also verify `24B156` `OLYHALDriverKit` <-> `22H390` `AppleOLYHAL` `setProperty` succeeds without a kernel ABI mismatch once `Start_Impl` advances past `initDebug`).
  2. Watch `bluetoothd` loading `BCM4377B2_*` `.bin` and `.ptb` files from `/usr/share/firmware/bluetooth/` once `AppleOLYHAL` exposes `"HWIdentifiers"`.
