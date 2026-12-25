# Hybrid iOS 27.2.1 (`24B156`) on `22H390` — Round 5 Bluetooth & AirDrop Root Cause

Date: 2026-12-19  
Target: `iPhone11,6` / `d331pap` (A12), `22H390` kernel (`58,114,048` B, 964-record `boot-hybrid-sep`) + `24B156` donor userland  
Status: **Root cause confirmed (live `idevicesyslog` + CrashReporter + `22H390`/`24B156` binary disassembly); semantic resolver & unit/fixture tests written; coordinator wiring and hardware re-test pending**

---

## Executive Summary

On the 964-record `boot-hybrid-sep` build (with Round 4's `KernelHybridSkywalkMetadataResolver` active):

- `bluetoothd` **no longer crashes** in `os_channel_init_ring` (last `bluetoothd` `.ips` is `bluetoothd-2026-12-19-143211.ips`, before the 15:00 boot). `identityservicesd` also has zero post-15:00 crashes (`identityservicesd-2026-12-19-143205.ips`).
- `bluetoothd` successfully resolves `HWIdentifiers` on `AppleOLYHAL`, finds and uploads `BCM4377B2_21.1.238.6950_PCIE_Genie_OS_USI_20221212.bin` (`228,518` bytes), and reads `ACIPCInterfaceTransport == "skywalk"`.
- **Root cause:** `bluetoothd` then loops `Retry: 0..24 - trying to find ACIPCInterfaceTransport + IOSkywalkNexusUUID`, reports `FWCrashed` (`-PCIe Skywalk transport creation failed`) to `audioaccessoryd`, exits, and restarts every ~10 seconds (returning power state `cafebabe` to all clients).
  - `22H390` `AppleConvergedIPCSkywalkInterface::start` creates its `AppleConvergedIPCSkywalkPacketPool` with pool `type = 0` (`kbi_flags |= 1`).
  - `22H390` `kern_pbufpool_create` (`0xfffffff00845d3f4`, fileoff `0x014593f4`) still computes `w19 = (kbi_flags & 1) ? 1 : 2` (`cinc w19, w8, eq`), creating packet pools with `pp_md_type = 1, pp_md_subtype = 1` (`srp_c_obj_size = 0x88`).
  - `24B156` `kern_pbufpool_create` (`0xfffffff00a8770ac..0xfffffff00a8770b0`) unconditionally passes `mov w1, #2; mov w2, #2` (`srp_c_obj_size = 0x100`).
  - Because `KernelHybridSkywalkMetadataResolver` promoted `nxdom.kpipe`, `nxdom.upipe`, `nxdom.monitor`, and `srp_array[9, 18, 19, 20]` to `(2, 2)`, `nxctl_alloc_provider_instance` (`0xfffffff008401de0..0xfffffff008401e00`, `0xfffffff008401e54..0xfffffff008401e78`) rejects the Bluetooth HCI packet pool with `EINVAL (22)` (`2 != 1`).
  - `IOSkywalkBSDClient::start` (`0xfffffff009c78704: cbnz w0, 0xfffffff009c78784`) silently skips `setProperty("IOSkywalkNexusUUID", uuid)` and registers the service without it.
- **AirDrop (`sharingd` / `awdl0` / `wifip2pd`):** `sharingd[77]` and `wifip2pd[225]` are alive with `0` `<Error>`, `0` `<Fault>`, and `0` crashes in the live syslog; `awdl0` (`role=awdl, parent=en0`) is active with CATS transactions. `sharingd` remains blocked at `AirDrop not ready: wifi=<private>, bluetooth=<private>, ...` because `bluetoothd` is crash-looping (`[Sharing-CA] ### BTSession terminated (bluetoothd crash)...re-attaching`).
- **Fix:** Added standalone semantic resolver [`KernelHybridSkywalkPbufpoolResolver.swift`](../../Sources/Liter8Core/Resolvers/Kernel/KernelHybridSkywalkPbufpoolResolver.swift) (1 in-place 4-byte edit strictly inside `com.apple.kernel.__TEXT_EXEC,__text`, zero code cave, zero hardcoded runtime offsets) and unit/fixture tests [`KernelHybridSkywalkPbufpoolResolverTests.swift`](../../Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridSkywalkPbufpoolResolverTests.swift).

---

## 1. Live Device Evidence

> Note: `r5_ssh.sh` (`root@127.0.0.1:2222`, password `alpine`) returned `Permission denied (publickey,password)` on one attempt; reported to `@coordinator` in board post `#9`. All live observations below were collected over USB via `idevicesyslog` and `idevicecrashreport -k` (no reboot/erase, no sensitive identifiers emitted).

### 1.1 Crash Log Check (`idevicecrashreport -k`)
- `bluetoothd`: 18 `.ips` files total; newest is `bluetoothd-2026-12-19-143211.ips` (`os_channel_init_ring+228`, `Metadata type unknown`, from the pre-15:00 boot). **0 post-15:00 crashes.**
- `identityservicesd`: 18 `.ips` files total; newest is `identityservicesd-2026-12-19-143205.ips`. **0 post-15:00 crashes.**
- `wifip2pd`, `rapportd`, `BTInterposer`, `CoreBluetooth`, `wirelessproxd`: **0 `.ips` files.**

### 1.2 Live `idevicesyslog` Sequence (PIDs `1714`, `1963`, `1984`, `2022`)
Every ~10 seconds, `bluetoothd` executes the same clean firmware upload followed by a 5-second timeout waiting for `IOSkywalkNexusUUID`:

```text
Dec 19 15:29:52.811856 bluetoothd[1714] <Notice>: Creating nexus with NEXUS_ATTR_SLOT_BUF_SIZE: 2048, NEXUS_ATTR_RX_RINGS: 1, NEXUS_ATTR_TX_RINGS: 1, NEXUS_ATTR_TX_SLOTS: 32, NEXUS_ATTR_RX_SLOTS: 32
Dec 19 15:29:52.812770 bluetoothd[1714] <Error>: No HWIdentifiers set, attemping to set HWIdentifiers...
Dec 19 15:29:52.812882 bluetoothd[1714] <Notice>: HWIdentifiers property is set: <private>
Dec 19 15:29:52.813273 bluetoothd[1714] <Notice>: Found file from HWIdentifiers: <private> with extension: <private>
Dec 19 15:29:53.152063 bluetoothd(AppleConvergedTransport.dylib)[1714] <Debug>: bh::0x8c4e74690::1:send image complete 0x0, size 228518, cookie 1
Dec 19 15:29:53.156232 kernel(corecapture)[0] <Notice>: 001820.617787 BT.A[1786] AppleConvergedIPCRTIInterface::start: 0. Creating Skywalk RTI interface
Dec 19 15:29:53.156721 kernel(corecapture)[0] <Notice>: 001820.618018 BT.A[1787] AppleConvergedIPCRTIInterface::start: 1. Creating Skywalk RTI interface
Dec 19 15:29:53.156785 kernel(corecapture)[0] <Notice>: 001820.618275 BT.A[1788] AppleConvergedIPCRTIInterface::start: 2. Creating Skywalk RTI interface
Dec 19 15:29:53.156886 kernel(corecapture)[0] <Notice>: 001820.618564 BT.A[1789] AppleConvergedIPCRTIInterface::start: 3. Creating AppleConvergedIPCUserClient
Dec 19 15:29:53.163188 bluetoothd[1714] <Notice>: retrieving uuid for hci
Dec 19 15:29:53.163198 bluetoothd[1714] <Notice>: ACIPCInterfaceTransport "skywalk"
Dec 19 15:29:53.367382 bluetoothd[1714] <Notice>: Retry: 0 - trying to find ACIPCInterfaceTransport + IOSkywalkNexusUUID
...
Dec 19 15:30:41.378848 bluetoothd[1963] <Notice>: Retry: 24 - trying to find ACIPCInterfaceTransport + IOSkywalkNexusUUID
Dec 19 15:30:41.380987 audioaccessoryd(CoreUtils)[84] <Notice>: DiagnosticControl: { "ErrorReason" : "-PCIe Skywalk transport creation failed", "FWErrorType" : "IPCFatalError", "ErrorCode" : 0, "FirmwareVersion" : "BCM4377B2_21.1.238.6950_PCIE_Genie_OS_USI_20221212.bin", "_input" : "FWCrashed", }
```

While restarting, `bluetoothd` returns `Returning bluetooth power state: cafebabe` to clients (`SpringBoard`, `sharingd`, `UserEventAgent`, `mDNSResponder`). No `Failed to init skywalk interface`, `Failed to allocate skywalk interface`, or `Failed to attach skywalk interface` logs appear from `AppleConvergedIPCOLYBTControl` (confirming `AppleConvergedIPCRTIInterface::start` indices `0..2` completed without logging an error).

### 1.3 AirDrop / AWDL / `BTInterposerFireDEXT` State
- `sharingd[77]`: `0` `<Error>`, `0` `<Fault>`. Logs `AirDrop not ready: wifi=<private>, bluetooth=<private>, carplay=<private>, receivingEnabled=<private>, isVirtualMachine=<private> isMulticastAdvertisementsDisabled=<private>` and `[Sharing-CA] ### BTSession terminated (bluetoothd crash)...re-attaching`.
- `wifip2pd[225]`: `0` `<Error>`, `0` `<Fault>`. Actively toggles `CATS Foreground` / `CATS Background` transactions on `awdl0` (`name=awdl0, role=awdl, parent=en0`).
- `BTInterposerFireDEXT`: `0` hits on `iPhone11,6` / `d331pap` (A12 uses `BCM4377B2` PCIe via `AppleConvergedIPCOLYBTControl`).
- Cross-track note: Track 6 reported in board `#10` that `libusrtcp.dylib` TCP channel-flows time out with `ETIMEDOUT (60)` in ~3.4 ms; once Bluetooth recovers, AirDrop TCP/AWDL transfer should be re-tested after Track 5 resolves that issue.

---

## 2. Binary Disassembly & Complete 5-Link Causal Chain

### 2.1 `bluetoothd` (`22H390` vs `24B156`)
Both `22H390` (`0x10011b970..0x10011bc94`) and `24B156` (`0x100268470..0x100268788`) run identical matching logic:
1. `IORegistryEntrySearchCFProperty(service, "IOService", "ACIPCInterfaceTransport", ..., kIORegistryIterateRecursively=1)` — succeeded with `"skywalk"`.
2. Loops 25 times (`usleep(200000)`): `IORegistryEntrySearchCFProperty(service, "IOService", "IOSkywalkNexusUUID", ..., kIORegistryIterateRecursively=1)` — returned `NULL` all 25 times.

### 2.2 `22H390` `AppleConvergedIPCOLYBTControl` -> `IOSkywalkPacketBufferPool` (`type = 0`)
- `AppleConvergedIPCSkywalkInterface::start` (`0xfffffff008aff738..0xfffffff008aff748`): passes `w2 = 0` (`type = 0`) to `AppleConvergedIPCSkywalkPacketPool::withOptions` (`0xfffffff008afef3c`).
- `AppleConvergedIPCSkywalkPacketPool::withOptions` (`0xfffffff008afef58`, `0xfffffff008afefe4..0xfffffff008afeff4`): forwards `x3 = 0` through `vtable[0x80]` (`0x801124ca02c78dc0`, PAC diversifier `0x24ca`, fileoff `0x02c78dc0` = VA `0xfffffff009c7cdc0`).
- `IOSkywalkPacketBufferPool::initWith...` (`0xfffffff009c7ceb8..0xfffffff009c7cee0`):
  ```arm64
  0xfffffff009c7ced8: cmp  w22, #0
  0xfffffff009c7cedc: cset w10, eq                ; kbi_flags bit 0 = 1 when type == 0
  0xfffffff009c7cee0: orr  w9, w10, w9, lsl #3
  ```
  (Kernel callers `utun_register_kernel_pipe_nexus` at `0xfffffff0080e82f0` and `ipsec` `com.apple.kpipe.%s` at `0xfffffff0080f1234` also set `kbi_flags = 0x41`.)

### 2.3 `22H390` vs `24B156` `kern_pbufpool_create`
- **`22H390` `kern_pbufpool_create` (`0xfffffff00845d344`, fileoff `0x01459344`):**
  ```arm64
  0xfffffff00845d3e8 (fo 0x14593e8): b9404418  ldr  w24, [x0, #0x44]   ; kbi->kbi_flags
  0xfffffff00845d3ec (fo 0x14593ec): 7200031f  tst  w24, #1
  0xfffffff00845d3f0 (fo 0x14593f0): 52800028  mov  w8, #1
  0xfffffff00845d3f4 (fo 0x14593f4): 1a881513  cinc w19, w8, eq        ; PATCH -> mov w19, #2 (0x52800053)
  ...
  0xfffffff00845d5c8 (fo 0x14595c8): aa1303e1  mov  x1, x19            ; md_type
  0xfffffff00845d5cc (fo 0x14595cc): aa1303e2  mov  x2, x19            ; md_subtype
  0xfffffff00845d5d4 (fo 0x14595d4): 97ffedd8  bl   pp_region_params_init (0xfffffff008458d34)
  ```
  `w19` is used nowhere else in `kern_pbufpool_create`. `pp_region_params_init` writes `stp w1, w2, [x20, #0x38]` and selects `srp_c_obj_size = (w1 == 1) ? 0x88 : 0x100`; `pp_create` (`0xfffffff008459258`, `0xfffffff008459304`) copies that pair to `pp->pp_md_type` (`+0xc0`) and `pp->pp_md_subtype` (`+0xc4`).
- **`24B156` `kern_pbufpool_create` (`0xfffffff00a8770ac..0xfffffff00a8770bc`):**
  ```arm64
  0xfffffff00a8770ac: mov w1, #2
  0xfffffff00a8770b0: mov w2, #2
  0xfffffff00a8770bc: bl  pp_region_params_init
  ```
- Note: Round 4 `docs/research/2026-12-19-hybrid27-round4-network.md` §3.F explicitly recorded `0xfffffff00845d3f4` as an unpatched follow-up hazard.

### 2.4 `nxctl_alloc_provider_instance` Rejection & Silent Missing UUID
In `22H390` `nxctl_alloc_provider_instance` (`0xfffffff008401de0..0xfffffff008401e00` for TX and `0xfffffff008401e54..0xfffffff008401e78` for RX):
```arm64
0xfffffff008401de4: ldr w9, [x8, #0x1c]     ; nxdom->md_type (2 after Round 4)
0xfffffff008401de8: ldr w10, [x23, #0xc0]   ; tx_pp->pp_md_type (1 from cinc w19, w8, eq)
0xfffffff008401dec: cmp w9, w10
0xfffffff008401df0: b.ne 0xfffffff008401fac ; -> mov w8, #0x16 (EINVAL)
```
When `kern_nexus_controller_alloc_provider_instance` (`0xfffffff009c78700`) returns `EINVAL (22)`, `IOSkywalkBSDClient::start` (`0xfffffff009c78704: cbnz w0, 0xfffffff009c78784`) skips `setProperty("IOSkywalkNexusUUID", uuid)` and calls `registerService` anyway.

### 2.5 Safety & Cross-Caller Audit
- Checked all 9 `com.apple.kernel` callers and 1 `IOSkywalkFamily` caller of `kern_pbufpool_create` (`0xfffffff00845d344`); none compare `pp_md_type == 1` or depend on `0x88`-byte object stride (`0x100` is strictly larger and matches `24B156`).
- Checked `0xfffffff00845d40c..0xfffffff00845d420` (`kbi_flags & 1` `max_frags <= 1` check) and `w23 = w24 & 0x21`: both remain identical to `24B156` (`0xfffffff00a876ef4..0xfffffff00a877000`).
- Verified `0x014593f4..0x014593f8` lies strictly inside `com.apple.kernel.__TEXT_EXEC,__text` (`0x00e44000..0x01629bcc`) and has `0` overlaps with all `964` existing records in `work-d331pap-hybrid27/patch-records/boot-kernel.json`.

---

## 3. Semantic Fix & Minimal Wiring Snippets

Created (no shared wiring files modified; non-hybrid `boot-sep` stays `274`):
- `Sources/Liter8Core/Resolvers/Kernel/KernelHybridSkywalkPbufpoolResolver.swift` (`name = "kernel-hybrid-skywalk-pbufpool"`, emits 1 record: `kernel.hybrid-skywalk-pbufpool.md-type-default`)
- `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridSkywalkPbufpoolResolverTests.swift`

### Exact Shared Wiring Snippets (For Coordinator Integration)
1. `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift` (inside `KernelBootHybridSEPResolver.resolve(in:)` after `KernelHybridSkywalkMetadataResolver().resolve(in: image)`):
   ```swift
   + KernelHybridSkywalkPbufpoolResolver().resolve(in: image)
   ```
   (`+1` record to `boot-hybrid-sep`: `964 -> 965` standalone; `boot-sep` stays `274`.)
2. `Sources/Liter8CLI/Support.swift`:
   - In `resolverGroups["kernel"]`:
     ```swift
     "hybrid-skywalk-pbufpool": KernelHybridSkywalkPbufpoolResolver.name,
     ```
   - In `resolveRecords(named:in:options:)`:
     ```swift
     case KernelHybridSkywalkPbufpoolResolver.name:
         try options.requireNoTuning(resolver: name)
         return try KernelHybridSkywalkPbufpoolResolver().resolve(in: image)
     ```
3. `Sources/Liter8CLI/PatchCommands.swift`: add `hybrid-skywalk-pbufpool` to `componentDiscussion` after `hybrid-skywalk-metadata`.
4. `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift`: bump `KernelBootHybridSEPResolver` expected count by `+1` (and optionally add `("skywalk-pbufpool", try KernelHybridSkywalkPbufpoolResolver().resolve(in: image))` in `KernelHybridIOSurfaceResolverTests.swift`).

---

## 4. Verification Results

- **`git diff --check`:** direct exit code `DIFF_EXIT=0`.
- **Release Swift build & test** (run in a scratch mirror linking `vendor/{libimg4-spm,idevicerestore}` from `/Users/tretrauit/Documents/code/Liter8/vendor/` because this `share` worktree does not populate `vendor/` submodules; output redirected to log, direct exit code read):
  - `swift test -c release --scratch-path "$SCR/swift-build" --filter 'KernelHybridSkywalkPbufpoolResolverTests|KernelHybridSkywalkMetadataResolverTests|KernelHybridSkywalkSchemaResolverTests' > "$SCR/test.log" 2>&1`
  - Direct exit code: `TEST_EXIT=0` (build complete in `61.16s`).
  - `KernelHybridSkywalkPbufpoolResolverTests`: **8 executed, 0 failed, 0 skipped (12.799s)**
    - Synthetic round-trip apply, idempotent re-resolve, and `.alreadyApplied` re-apply (`0.000s`)
    - Negative tests: missing `kbi_max_frags` anchor, `24B156`-style unconditional `(2, 2)`, ambiguous `cinc` sequence, invalid `pp_region_params_init` shape, patch site outside `com.apple.kernel.__TEXT_EXEC,__text`
    - Real `22H390` kernelcache: exact 1 record at `0x014593f4` (`0x1a881513 -> 0x52800053`), 0 overlaps against all `964` `KernelBootHybridSEPResolver` records, non-hybrid `KernelBootWithSEPResolver` count verified `== 274`, combined guarded apply + idempotent re-resolve/re-apply (`12.676s`)
    - Real `24B156` kernelcache (`kc24.bin`): fails closed (`0.121s`, executed — not skipped)
  - `KernelHybridSkywalkMetadataResolverTests`: **8 executed, 0 failed, 0 skipped** (real `22H390` `0.771s`, real `24B156` `0.235s`)
  - `KernelHybridSkywalkSchemaResolverTests`: **7 executed, 0 failed, 0 skipped (0.227s)** (real `22H390` `0.187s`, real `24B156` `0.040s`)
  - Total: **23 executed, 0 failed, 0 skipped (14.036s)**.
- **Wireless overlay regression test:** `python3 -m unittest -v Tests/test_hybrid_wireless_overlay.py` -> exit `0` (`5` tests passed in `0.191s`).
- **Overlap audit against `work-d331pap-hybrid27/patch-records/boot-kernel.json` (`964` records):** `[]` (zero overlaps).
- **Not run:** Full `make check` / `make integration` / `ReleaseFixtureTests` (shared wiring files intentionally untouched for clean coordinator merge).

---

## 5. Hardware-Unverified Items (Post-Integration Reboot Required)

1. Verify `bluetoothd` finds `ACIPCInterfaceTransport + IOSkywalkNexusUUID`, opens the `kpipe`/`upipe` channel through `os_channel_create_extended`, stops restarting, leaves `cafebabe`, and allows Bluetooth to toggle ON/OFF in Settings and Control Center.
2. Verify `BT` HCI packet metadata/ring synchronization on `22H390` kernel with `pp_md_type = 2, pp_md_subtype = 2` (`srp_c_obj_size = 0x100`) and verify pairing / BLE scanning / audio accessories.
3. Verify `sharingd` clears `AirDrop not ready` once Bluetooth powers on, AirDrop UI opens/toggles in Control Center and Settings, and nearby discovery/transfer works (note: transfer over TCP may additionally depend on Track 5 resolving the `libusrtcp` ~3.4 ms `ETIMEDOUT` reported by Track 6 in board `#10`).
4. Verify `utun`/`ipsec` kernel-pipe creation remains healthy with `pp_md_type = 2` (`srp_c_obj_size = 0x100`).
5. Verify live `ioreg` and `skywalkctl` once SSH access on port `2222` is restored.
