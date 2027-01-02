# Hybrid iOS 27.2.1 (`24B156`) on `22H390` — Round 4 Network / Skywalk Metadata Investigation

Date: 2026-12-19  
Target: `iPhone11,6` / `d331pap` (A12), `22H390` kernel (`58,114,048` B) + `24B156` donor userland  
Status: **Root causes confirmed (crash logs + live + static); semantic resolver & unit/fixture tests passing; wiring and hardware re-test pending**

## Executive Summary

After Round 3 (`KernelHybridSkywalkSchemaResolver`, 32 records) fixed `struct __user_channel_schema`'s version (`18 -> 19`) and `+0x10` field shift, `os_channel_create_extended` stopped failing with `ENOMEM (12)` and progressed into `24B156` `libsystem_kernel.dylib` `_os_channel_init_ring`.

There, **180 of 196 (`91.8%`)** `2026-12-19-13*` `.ips` crash logs on the live 744-record boot trap on two exact metadata-type guards:

1. **148 crashes (`pc = +0x6e4`, `x8 = 1`, `"Metadata subtype unknown"`):** `22H390` `nx_fsw_prov_params_adjust_cb` overrides `flowswitch`'s `nxp_md_subtype` from `2` down to `1` (`NEXUS_META_SUBTYPE_PAYLOAD`). `24B156` removed that override completely, leaving `flowswitch` at `(2, 2)`. This single line crashes `MobileSafari`, `AppStore`/`appstored`, `Discord`, `SpringBoard`, `networkserviceproxy`, `apsd`, `geod`, `mDNSResponder`, `cloudd`, `akd`, `amsaccountsd`, `appleaccountd`, `trustd`, `remoted`, `replicatord`, `intelligenceflowd`, `remotepairingdeviced`, and 20 other processes.
2. **32 crashes (`pc = +0x6c0`, `x8 = 1`, `"Metadata type unknown"`):** `bluetoothd` (`16x`) and `identityservicesd` (`16x`) open non-`flowswitch` channels (`upipe` / `kpipe`), where `22H390` initializes both `nxdom` descriptors (`upipe`, `kpipe`, `monitor`) and `srp_array` entries `[9]` (`umd`), `[18]` (`kmd`), `[19]` (`rxkmd`), and `[20]` (`txkmd`) to `(1, 1)` instead of `24B156`'s `(2, 2)`.

Separately, **`Discord-2026-12-19-133753.ips`** is a non-Skywalk `SIGSEGV` in `swift_getObjCClassFromObject` (`UIKitCore` / `-[UITraitCollection encodeWithCoder:]`, possible PAC failure, also noted in Track 3), and `skywalkctl flow-switch` reports `Error, mismatching sk_stats_flow_switch, quit` (`0xc40` vs `0xc50`, intentionally left out of scope because it is a separate stats-struct ABI difference, not the channel-init crash).

---

## 1. Crash Log Breakdown (`2026-12-19-13*`, 196 `.ips` files)

Exact classification from the pulled `ips_all` dump (`148 + 32 + 16 = 196`):

### Cluster A — 148 crashes: `_os_channel_init_ring` `Metadata subtype unknown` (`pc & 0xfff = 0x6e4`, `x8 = 1`)
- Callers:
  - `114x`: `nw_endpoint_flow_attach_channel_protocol(NWConcrete_nw_endpoint_handler*, nw_protocol*, nw_protocol_level_t)`
  - `34x`: `-[nw_ip_channel_inbox initWithPath:flow:parameters:delegate:]`
- Affected processes:
  - `networkserviceproxy` (17), `remoted` (16), `apsd` (12), `geod` (11), `mDNSResponder` (11), `cloudd` (10), `WeatherWidget` (9), `replicatord` (9), `intelligenceflowd` (6), `amsengagementd` (4), `mobileassetd` (4), `parsecd` (3), `remotepairingdeviced` (3), `Weather` (2), `akd` (2), `amsaccountsd` (2), `appleaccountd` (2), `appstored` (2), `com.apple.NeighborhoodActivityConduitService` (2), `itunescloudd` (2), `weatherd` (2), `Discord` (1), `MobileSafari` (1), `NewsToday2` (1), `SpringBoard` (1), `StocksWidget` (1), `captiveagent` (1), `cloudtelemetryd` (1), `com.apple.Safari.SafeBrowsing.Service` (1), `featureaccessd` (1), `icloudmailagent` (1), `kbd` (1), `maild` (1), `passd` (1), `photoanalysisd` (1), `transparencyd` (1), `trustd` (1), `webprivacyd` (1).

### Cluster B — 32 crashes: `_os_channel_init_ring` `Metadata type unknown` (`pc & 0xfff = 0x6c0`, `x8 = 1`)
- Caller: `os_channel_create_extended` (`32x`).
- Affected processes: `bluetoothd` (16), `identityservicesd` (16).

### Non-Skywalk `13*` logs (16 files)
- `Discord-2026-12-19-133753.ips`: `libswiftCore.dylib:swift_getObjCClassFromObject` (`pc_low=0x67c`) via `UIKitCore` `-[UITraitCollection encodeWithCoder:]` <- `-[_UISceneHostingView initWithSceneHostingController:]` — separate from Skywalk (needs separate re-test after Skywalk fix).
- `locationd-2026-12-19-133922.ips`: `libdispatch.dylib:_dispatch_lane_serial_drain` (`pc_low=0x6cc`) — owned by Track 6 (`KernelHybridWorkloopFlagResolver`).
- `AegirPoster-2026-12-19-134444.ips`: `objc_msgSend`; `AegirPoster-2026-12-19-134449.ips`: `IOGPUMetalSuballocatorAllocate` — Track 3 / graphics.
- `Bridge-2026-12-19-134340.ips` (`bug_type=509`), `Preferences-2026-12-19-133038/133353/134059/134328.ips` (`bug_type=509`), `Preferences-2026-12-19-134548/134705.ips` (`semaphore_wait_trap`), `Photos-2026-12-19-134731.ips` (`__ulock_wait2`), `WeatherPoster-2026-12-19-134454.ips` (`bug_type=509`), `WeatherPoster-2026-12-19-134459[.000].ips` (`mach_msg2_trap`) — downstream watchdogs / XPC waits on dead `bluetoothd`/`geod`/`remoted`/`replicatord`/`intelligenceflowd` (cross-referenced in Tracks 4 & 6).
- `ResetCounter-2026-12-19-132908.ips`: non-JSON reset counter.

---

## 2. Live Device Diagnostics

Captured read-only via batched SSH (port 2222, `/tmp/l8-ssh.lock`, no reboot/erase):
- **L2/L3:** `en0` `UP, RUNNING`, IPv4 and IPv6 global/temporary addresses assigned, default IPv4 and IPv6 routes present (`en0`).
- **Skywalk state:** `Skywalk is enabled currently`.
- **`skywalkctl channel`:** Zero userland channels open (only `kernel_task` ports `0`/`1` on `anpi0`, `nan0`, `en2`, `en0`, `awdl0`).
- **`skywalkctl tree`:** `flow-switch` (`com.apple.flowswitch.en0`), `net-if`, `kernel-pipe` (`IOSkywalkBSDClient`), and `user-pipe` (`WiFiAware`, `RapportNetworkAgent`) all present with `meta_size: 256`.
- **`skywalkctl memory`:** All active pools (`PDP Tx/Rx`, `AppleBCMWLANSkywalkPool`, `anpi0`, `en1`, `en2`) already allocate `obj_size = 256`.
- **`skywalkctl flow-owner`:** 20+ stale PID-bound flow-owner entries left behind by crashed `replicatord` and `intelligenceflow` processes on `en0`/`en2`/`anpi0`/`awdl0`.
- **`skywalkctl flow-switch`:** `Error, mismatching sk_stats_flow_switch, quit` (stats struct size `0xc40` in `22H390` vs `0xc50` in `24B156`).

---

## 3. Root-Cause Disassembly (`24B156` Userland vs `22H390` vs `24B156` Kernel)

### A. `24B156` `libsystem_kernel.dylib` `_os_channel_init_ring` (`0x23cbd25dc`)
```arm64
0x23cbd2600: ldr   w8, [x10, #0x150]     ; csm_md_type (shifted +0x10 by Round 3)
0x23cbd2604: cmp   w8, #0x2              ; NEXUS_META_TYPE_PACKET (2)
0x23cbd2608: b.ne  0x23cbd26a0           ; -> "Metadata type unknown" + brk #1 at 0x23cbd26c0
0x23cbd260c: ldr   w8, [x10, #0x154]     ; csm_md_subtype (shifted +0x10 by Round 3)
0x23cbd2610: cmp   w8, #0x2              ; NEXUS_META_SUBTYPE_RAW (2)
0x23cbd2614: b.ne  0x23cbd26c4           ; -> "Metadata subtype unknown" + brk #1 at 0x23cbd26e4
```
Round 3's `work-d331pap-hybrid27/patch-records/boot-kernel.json` (`744` records total) already shifts both stores in `ch_schema_init` to `+0x150` and `+0x154` (`0x140069c: 484101b9 -> 485101b9`, `0x14006a4: 484501b9 -> 485501b9`).

### B. `flowswitch` `nxp_md_subtype` override (`22H390` `0xfffffff008410da4` vs `24B156` `0xfffffff00a814b74`)
`22H390` `nxdom` for `flowswitch` (`fo=0x33bc4f0`, `type=3`) starts at `md=(2, 2)`, but `com.apple.nexus.flowswitch` (`+0xa0`) invokes `nx_fsw_prov_params_adjust_cb` (`sub_fffffff008410da4`, fileoff `0x140cda4`), which forces `md_subtype = 1`:
```arm64
; 22H390 sub_fffffff008410da4 (fo=0x140cdb8..0x140cdcc)
0xfffffff008410db8: ldr  x8, [x2]         ; &nxp->nxp_md_subtype
0xfffffff008410dbc: mov  w9, #0x1         ; 0x52800029 -> PATCH to mov w9, #0x2 (0x52800049)
0xfffffff008410dc0: str  w9, [x8]
0xfffffff008410dc4: ldr  x8, [x2, #0x8]   ; &nxp_stats_size
0xfffffff008410dc8: mov  w9, #0xc40       ; sk_stats_flow_switch size (DO NOT change)
0xfffffff008410dcc: str  w9, [x8]
```
In `24B156` (`sub_fffffff00a814b74`), the `[x2]` override was removed completely:
```arm64
; 24B156 sub_fffffff00a814b74
0xfffffff00a814b88: ldr  x8, [x2, #0x8]
0xfffffff00a814b8c: mov  w9, #0xc50
0xfffffff00a814b90: str  w9, [x8]
```
Note: `"sk_max_flows > 0 && sk_max_flows <= NX_FLOWADV_MAX"` has two xrefs in `22H390`: `0xfffffff008410f3c` (inside `nx_fsw_prov_params_adjust_cb`) and `0xfffffff008422f98` (`flow.c`). Only `nx_fsw_prov_params_adjust_cb` contains the `[x2]` / `[x2, #8]` parameter-adjust sequence.

### C. `nxdom` structs (`22H390` vs `24B156`)
`nxdom_attach_all` (`0xfffffff008408dcc`) makes 5 `BL` calls to `nx_dom_prov_attach` (`0xfffffff008408eec`), which checks `type < 5`, `(md_type - 1) < 2`, and `(md_subtype - 1) < 2` (`nexus_kern.c` lines `0xb8`, `0xc4`, `0xd0`).

| Domain | `type` | `22H390` fileoff | `22H390` `md` / `sz` | `24B156` fileoff | `24B156` `md` / `sz` |
| --- | ---: | --- | --- | --- | --- |
| `flowswitch` | 3 | `0x33bc4f0` | `(2, 2)` / `(0xa0, 0xa0)` | `0x3ce9368` | `(2, 2)` / `(0xa0, 0xa0)` |
| `monitor` | 4 | `0x33bcf80` | `(1, 1)` / `(0x88, 0x88)` | *(removed)* | — |
| `netif` | 2 | `0x33bd998` | `(2, 2)` / `(0xa0, 0xa0)` | `0x3ce9df8` | `(2, 2)` / `(0xa0, 0xa0)` |
| `upipe` | 0 | `0x33be5c0` | `(1, 1)` / `(0x88, 0x88)` | `0x3ceaa20` | `(2, 2)` / `(0x88, 0x88)` |
| `kpipe` | 1 | `0x33befd8` | `(1, 1)` / `(0x88, 0x88)` | `0x3ceb438` | `(2, 2)` / `(0x88, 0x88)` |

`24B156` kept `md_size = 0x88` on `upipe`/`kpipe`, so only `+0x1c` (`md_type`) and `+0x20` (`md_subtype`) need changing from `1` to `2`.

### D. `srp_array` default Skywalk region parameters (`28 * 0x48 = 0x7e0` bytes)
Both `nx_prov_params_copy` (`0xfffffff00840c04c`) and `kern_pbufpool_create` (`0xfffffff00845d490`) reference the same table (`22H390` `fo=0x00a278a8`, `va=0xfffffff007a2b8a8`; `24B156` `fo=0x00c336d8`). Entries `[9]`, `[18]`, `[19]`, and `[20]` carry `magic = 0x00900000` and are the sole non-zero metadata entries:
- `22H390`: `(1, 1)` at `+0x38/+0x3c` for `[9] umd` (`0x00a27b30`), `[18] kmd` (`0x00a27db8`), `[19] rxkmd` (`0x00a27e00`), `[20] txkmd` (`0x00a27e48`). (Entry `[26]` has `magic = 0x0` in `22H390`, so the resolver checks `magic == 0x00900000` only on target entries `[9, 18, 19, 20]` and `index == i` across all 28 entries.)
- `24B156`: `(2, 2)` for all four entries.

### E. Memory-Safety Proof (`0x88 -> 0x100`)
In `22H390` `pp_region_params_init` (`0xfffffff008458d34`), switching `md_type` from `1` to `2` automatically selects `srp_c_obj_size = 0x100` (256 bytes, matching `24B156`) instead of `0x88`:
```arm64
0xfffffff008458d6c: cmp w1, #0x1
0xfffffff008458d70: b.eq 0xfffffff008458d84    ; mov w8, #0x88
0xfffffff008458d74: cmp w1, #0x2
0xfffffff008458d78: b.ne 0xfffffff008459048
0xfffffff008458d7c: mov w8, #0x100             ; matches 24B156 packet metadata size
```
That keeps `24B156` `_os_packet_get_next_buflet` (`0x23cbcbbc4`) packet metadata accesses in bounds.

### F. Noted Follow-Up Hazard (Not Patched Here)
`22H390` `kern_pbufpool_create` (`0xfffffff00845d3e8..0xfffffff00845d3f4`) still computes `w19 = (kbi_flags & 1) ? 1 : 2` and passes `x1 = x19, x2 = x19` to `pp_region_params_init` (`0xfffffff00845d5c8..cc`), whereas `24B156` (`0xfffffff00a8770ac..b0`) unconditionally passes `mov w1, #2; mov w2, #2`. Three `22H390` callers (`0xfffffff0080e8330` `utun_register_kernel_pipe_nexus`, `0xfffffff0080eb848`, and `0xfffffff0080f126c` `com.apple.kpipe.%s`) set bit 0 (`0x41` or `0x1` — note `0xfffffff0080eb80c` writes `#1` at `fp - 0x94 = kbi + 0x4c`, not `+0x44`). None of the 180 `13*` crashes hit `utun`/`kpipe` pool creation, and all live pools already report `obj_size = 256`, so `0xfffffff00845d3f4` is intentionally left unpatched until a VPN/`utun`/`ipsec` crash reproduces and `22H390` caller expectations on `pp_md_type` are verified.

---

## 4. Semantic Fix: `KernelHybridSkywalkMetadataResolver`

Created (no shared wiring files edited; non-hybrid `boot-sep` 274 records untouched; no `git commit`):
- `Sources/Liter8Core/Resolvers/Kernel/KernelHybridSkywalkMetadataResolver.swift` (`name = "kernel-hybrid-skywalk-metadata"`)
- `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridSkywalkMetadataResolverTests.swift`

Emits **15** in-place 4-byte `PatchRecord` values with zero hardcoded runtime offsets, strict uniqueness/bounds/magic/index checks, and uniform all-or-nothing clean vs patched state enforcement:

| Record ID | `22H390` fileoff | Original | Replacement | Meaning |
| --- | --- | --- | --- | --- |
| `kernel.hybrid-skywalk-metadata.fsw-md-subtype` | `0x0140cdbc` | `52800029` | `52800049` | `mov w9, #1 -> #2` in `nx_fsw_prov_params_adjust_cb` |
| `kernel.hybrid-skywalk-metadata.nxdom.upipe.md-type` | `0x033be5dc` | `1` | `2` | `upipe` `nxdom.md_type` |
| `kernel.hybrid-skywalk-metadata.nxdom.upipe.md-subtype` | `0x033be5e0` | `1` | `2` | `upipe` `nxdom.md_subtype` |
| `kernel.hybrid-skywalk-metadata.nxdom.kpipe.md-type` | `0x033beff4` | `1` | `2` | `kpipe` `nxdom.md_type` |
| `kernel.hybrid-skywalk-metadata.nxdom.kpipe.md-subtype` | `0x033beff8` | `1` | `2` | `kpipe` `nxdom.md_subtype` |
| `kernel.hybrid-skywalk-metadata.nxdom.monitor.md-type` | `0x033bcf9c` | `1` | `2` | `monitor` `nxdom.md_type` |
| `kernel.hybrid-skywalk-metadata.nxdom.monitor.md-subtype` | `0x033bcfa0` | `1` | `2` | `monitor` `nxdom.md_subtype` |
| `kernel.hybrid-skywalk-metadata.srp.umd.md-type` | `0x00a27b68` | `1` | `2` | `srp_array[9]` `md_type` |
| `kernel.hybrid-skywalk-metadata.srp.umd.md-subtype` | `0x00a27b6c` | `1` | `2` | `srp_array[9]` `md_subtype` |
| `kernel.hybrid-skywalk-metadata.srp.kmd.md-type` | `0x00a27df0` | `1` | `2` | `srp_array[18]` `md_type` |
| `kernel.hybrid-skywalk-metadata.srp.kmd.md-subtype` | `0x00a27df4` | `1` | `2` | `srp_array[18]` `md_subtype` |
| `kernel.hybrid-skywalk-metadata.srp.rxkmd.md-type` | `0x00a27e38` | `1` | `2` | `srp_array[19]` `md_type` |
| `kernel.hybrid-skywalk-metadata.srp.rxkmd.md-subtype` | `0x00a27e3c` | `1` | `2` | `srp_array[19]` `md_subtype` |
| `kernel.hybrid-skywalk-metadata.srp.txkmd.md-type` | `0x00a27e80` | `1` | `2` | `srp_array[20]` `md_type` |
| `kernel.hybrid-skywalk-metadata.srp.txkmd.md-subtype` | `0x00a27e84` | `1` | `2` | `srp_array[20]` `md_subtype` |

Overlap check: `0` byte overlaps against all `744` records in `work-d331pap-hybrid27/patch-records/boot-kernel.json` and against `KernelHybridSkywalkSchemaResolver` (`32` records).

---

## 5. Exact Shared Wiring Snippets (For Coordinator Integration)

1. `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift` (after line 193, inside `KernelBootHybridSEPResolver.resolve(in:)`):
   ```swift
   + KernelHybridSkywalkMetadataResolver().resolve(in: image)
   ```
   (`+15` records to `boot-hybrid-sep`; non-hybrid `boot-sep` stays `274`.)
2. `Sources/Liter8CLI/Support.swift`:
   - After line 62 (`resolverGroups["kernel"]`):
     ```swift
     "hybrid-skywalk-metadata": KernelHybridSkywalkMetadataResolver.name,
     ```
   - After line 306 (`resolveRecords(named:in:options:)`):
     ```swift
     case KernelHybridSkywalkMetadataResolver.name:
         try options.requireNoTuning(resolver: name)
         return try KernelHybridSkywalkMetadataResolver().resolve(in: image)
     ```
3. `Sources/Liter8CLI/PatchCommands.swift` (line 30, `componentDiscussion`): add `hybrid-skywalk-metadata` after `hybrid-skywalk-schema`.
4. Optional: `Tests/Liter8CoreTests/KernelHybridIOSurfaceResolverTests.swift` (~line 248): add `("skywalk-metadata", try KernelHybridSkywalkMetadataResolver().resolve(in: image)),` to the `22H390` disjointness check.

---

## 6. Verification Results

- **Release Swift tests** (`swift test -c release --scratch-path /tmp/liter8-build-track1 --filter 'KernelHybridSkywalkMetadataResolverTests|KernelHybridSkywalkSchemaResolverTests' > /tmp/track1-test.log 2>&1`):
  - Direct exit code: `TEST_EXIT=0`
  - `KernelHybridSkywalkMetadataResolverTests`: **8 executed, 0 failed, 0 skipped (0.582s)**
    - Synthetic round-trip apply, idempotent re-resolve, and `alreadyApplied` re-apply
    - Negative tests: missing `sk_max_flows` anchor, removed `fsw` override (simulating `24B156`), mixed clean/patched state, missing 5th `nxdom` caller, corrupt `srp_array[18]` index
    - Real `22H390` kernelcache: exact 15 records, disjoint from `KernelHybridSkywalkSchemaResolver` (32 records), combined guarded apply + idempotent re-resolve/re-apply (`0.441s`)
    - Real `24B156` kernelcache: fails closed (`0.139s`)
  - `KernelHybridSkywalkSchemaResolverTests`: **7 executed, 0 failed, 0 skipped (0.204s)**
- **Overlap audit against `work-d331pap-hybrid27/patch-records/boot-kernel.json` (`744` records):** `overlaps=[]`.
- **Not run / unaffected:** Full `make check` / `make integration` / `boot-sep` post-wiring count (shared wiring files are intentionally untouched by Track 1).

---

## 7. Hardware-Unverified Items

1. Rebuilding and booting the Round 5 hybrid kernelcache with `KernelHybridSkywalkMetadataResolver` wired in, confirming userland channels open in `skywalkctl channel` and verifying `MobileSafari`, `AppStore`/`appstored`, `iCloud`/`cloudd`/`akd`/`apsd`, `mDNSResponder`, `trustd`, `SpringBoard`, `bluetoothd`, `identityservicesd`, `remoted`, `replicatord`, and `geod` pass `_os_channel_init_ring` with zero `+0x6c0`/`+0x6e4` crashes.
2. Runtime behavior of `upipe`/`kpipe`/`monitor` channels on `22H390` kernel once promoted from `(1, 1)` to `(2, 2)` (static `pp_region_params_init` size promotion `0x88 -> 0x100` is verified; live `bluetoothd`/`identityservicesd`/`WiFiAware`/`RapportNetworkAgent` traffic is unverified).
3. Whether secondary failures emerge once `_os_channel_init_ring` passes: e.g., `nexusadv` versioning, `sk_stats_flow_switch` (`0xc40` vs `0xc50`), `utun`/`ipsec` `kern_pbufpool_create` `kbi_flags & 1` (`0xfffffff00845d3f4`), DNS/TLS/`trustd`, or `Discord-2026-12-19-133753.ips` (`swift_getObjCClassFromObject` / `UITraitCollection`).
4. Downstream watchdogs observed by Tracks 4 & 6 (`Bridge`, `Preferences`, `Photos`, `WeatherPoster`, `iPhone Storage`) after `geod`/`bluetoothd`/`remoted`/`replicatord`/`intelligenceflowd` stay alive.
5. `boot-sep == 274` verification after coordinator wiring.
