# Hybrid iOS 27.2.1 (`24B156`) on `22H390` — Round 3 Network / Wi-Fi Internet Investigation

Date: 2026-12-19  
Target: `iPhone11,6` / `d331pap` (A12), `22H390` kernel (`58,114,048` B) + `24B156` donor userland  
Status: **Root cause confirmed (live + static); semantic resolver & unit tests written; wiring and hardware re-test pending**

## Executive Summary

Wi-Fi L2/L3 connectivity, IPv4/IPv6 routing, ARP/NDP, and `mDNSResponder` DNS resolution all work on the live device. Apps and system daemons cannot reach the internet because **Skywalk userland channel creation fails with `ENOMEM (12)` on every connection attempt**, causing `nw_connection` to report `POSIX [50: Network is down]`.

The confirmed P0 root cause is a **`struct __user_channel_schema` ABI break** between `22H390` XNU (`csm_ver = 18 / 0x12`, fields starting at `+0x118`, header size `0x160`) and `24B156` `libsystem_kernel.dylib` (`csm_ver = 19 / 0x13`, new zeroed 16-byte field at `+0x118..+0x127`, every subsequent field shifted `+0x10`, header size `0x170`).

A secondary non-DNS-blocking issue observed in live logs (`necp_application_find_policy_match_internal` delegation denials and `mDNSResponder` `SO_DELEGATED[_UUID]` returning `EACCES (13)`) matches Track 5's board `#13` finding (`Sandbox` `mpo_priv_grant` returning `EPERM` for non-root callers because `KernelHybridSandboxResolver` clears `SB_GRANT`). Track 5 owns that fix (`KernelHybridPrivGrantResolver.swift`).

---

## 1. Live Device Diagnostics

Captured read-only over USB (`idevicesyslog` ~12 s, `68,623` lines; batched stock-path SSH diagnostics serialized via `mkdir`/`rmdir /tmp/l8-ssh.lock`). No reboot or modification was performed.

### Working layers
- **Interface & link:** `en0` is `UP, RUNNING`, `status: active`, link quality `100 (good)`, IPv4 `192.168.1.247/24`, IPv6 global autoconf + temporary addresses.
- **Routing & neighbors:** Default IPv4 route `192.168.1.1` on `en0` (ARP resolved), default IPv6 route `fe80::1%en0` (NDP resolved).
- **Packet counters (`netstat -I en0 -b -n`):** `Ipkts=918 (Ierrs=0, Ibytes=158951)`, `Opkts=530 (Oerrs=0, Obytes=50061)`.
- **NECP policy drops (`netstat -s`):** `0 packet dropped due to NECP policy`.
- **Skywalk state (`skywalkctl status`, `skywalkctl memory`, `vm_stat`):** `Skywalk is enabled currently`; memory sum `4,685,824` bytes (~4.6 MB, no exhaustion); `4,099` free 16 KB pages.
- **Skywalk flow routes (`skywalkctl flow-route`):** Active cached IPv4/IPv6 routes via `en0` exist for external hosts.
- **DNS (`mDNSResponder[155]`):** `10` valid responses in the 12 s capture, e.g.:
  ```text
  mDNSResponder[155] <Notice>: [Q17450] Received acceptable 65-byte response ... over UDP via en0/12 -- id: 0x8DD5 (36309), flags: 0x8180 (R/Query, RD, RA, NoError)
  ```
- **Path evaluation:** Satisfied over Wi-Fi (`satisfied (Path is satisfied), interface: en0[802.11], ipv4, ipv6, dns, uses wifi`).

### Exact failing signature
`68` paired occurrences (`136` error lines) in the 12 s capture across `cloudd` (`55`), `geod` (`10`), `maild` (`2`), and `akd` (`1`):
```text
maild(Network)[367] <Error>: nw_channel_create os_channel_create [12: Cannot allocate memory]
maild(Network)[367] <Error>: nw_channel_create_with_attributes Channel creation with attributes failed with key: 1E0DE4B9-D411-4C43-84C6-BF13C2161B3F-2, existing channels none, backtrace limit exceeded
maild(Message)[367] <Notice>: [01-DG] state: waiting, POSIX [50: Network is down]
cloudd(Network)[153] <Notice>: nw_connection_report_state_with_handler_on_nw_queue [C149] reporting state failed error Network is down
```

`skywalkctl channel` confirms `Instances: 24`, with all 10 listed ports owned by `kernel_task.0 (fd -1)` (zero userland channels). `skywalkctl tree` for `com.apple.flowswitch.en0` (`1E0DE4B9-D411-4C43-84C6-BF13C2161B3F`) shows `"children": []`.

---

## 2. Static & ABI Comparison (`22H390` Kernel vs `24B156` Userland)

### Compatible interfaces (verified unchanged)
- Skywalk/NECP syscall numbers and signatures match via `ipsw kernel syscall`:
  - `channel_open` (`510`): `sizeof(struct ch_init) = 0x48 (72)`, `ci_version = 1` in both `k22` (`0xfffffff0083ee628`) and `k24` (`0xfffffff00a7e568c`).
  - `channel_get_info` (`511`): `sizeof(struct ch_info) = 0x180 (384)` in both `k22` (`0xfffffff0083eecb8`) and `k24` (`0xfffffff00a7e6360`).
  - `channel_sync` (`512`), `channel_get_opt` (`513`), `channel_set_opt` (`514`), `nexus_open` (`503`), `necp_match_policy` (`460`), `necp_open` (`501`), `necp_client_action` (`502`), `necp_session_open` (`522`), `necp_session_action` (`523`).
- Ring descriptor object size is `0x60` (96 bytes) in both `k22` and `k24` across all four `nx_*_prov_mem_new` sites.
- `necp_client_action`: `k22` handles actions `1..26` (`cmp w16, #0x19`); `k24` handles `1..27` (`cmp w16, #0x1a`, adding action `27`). No live failure tied to action `27` was seen in the capture.

### Breaking mismatch: `struct __user_channel_schema`
In `24B156` `libsystem_kernel.dylib` `_os_channel_create_extended` (`0x23cbd1e34`):
```arm64
23cbd2088: ldr   w8, [x25, #0x130]      ; csm_alloc_rings (shifted +0x10)
23cbd208c: lsl   w12, w8, #1
23cbd2090: ldr   w0, [x25, #0x134]      ; csm_event_rings (shifted +0x10)
23cbd2094: ldr   w11, [x25, #0x138]     ; csm_large_alloc_rings (shifted +0x10)
...
23cbd2140: mov   w11, #0x60
23cbd2144: umull x10, w10, w11
23cbd2150: add   x0, x10, #0x48
23cbd2154: blraa x9, x8                 ; malloc(0x48 + 0x60 * total_rings)
23cbd2158: cbz   x0, 0x23cbd224c        ; -> mov w20, #0xc (ENOMEM)
...
23cbd218c: ldr   w9, [x8]               ; csm_ver
23cbd2190: cmp   w9, #0x13              ; expects 19 (k22 writes 18 = 0x12)
23cbd2194: b.ne  0x23cbd24e8            ; -> brk #1 at 0x23cbd2588
23cbd2198: ldr   w9, [x8, #0x150]       ; csm_md_type (shifted +0x10)
```

Because `22H390` leaves `csm_stats_offs` at `+0x130`, `24B156` reads shifted garbage into `total_rings`, fails `malloc` with `ENOMEM (12)`, closes the channel fd, and returns `NULL` before even reaching the `csm_ver == 0x13` trap.

### Field-by-field diff (`ch_schema_init`: `k22` `0x01400048` vs `k24` `0x037fce34`)

| Field | `22H390` offset / value | `24B156` offset / value |
| --- | --- | --- |
| `csm_ver` | `+0x000` = `0x12` (18) | `+0x000` = `0x13` (19) |
| `csm_kern_name[0x100]` | `+0x008..+0x107` | `+0x008..+0x107` |
| `csm_kern_uuid[0x10]` | `+0x108..+0x117` | `+0x108..+0x117` |
| *(new 16-byte reserved/field)* | *(absent)* | `+0x118..+0x127` (zeroed by `bzero`) |
| `csm_tx_rings` | `+0x118` | `+0x128` |
| `csm_rx_rings` | `+0x11c` | `+0x12c` |
| `csm_alloc_rings` | `+0x120` | `+0x130` |
| `csm_event_rings` | `+0x124` | `+0x134` |
| `csm_large_alloc_rings` | `+0x128` | `+0x138` |
| `csm_stats_type` | `+0x12c` | `+0x13c` |
| `csm_stats_offs` | `+0x130` | `+0x140` |
| reserved pointer (0 in BSS) | `+0x138` | `+0x148` |
| `csm_md_type` | `+0x140` | `+0x150` |
| `csm_md_subtype` | `+0x144` | `+0x154` |
| `csm_flowadv_offs` | `+0x148` | `+0x158` |
| `csm_flowadv_max` | `+0x150` | `+0x160` |
| `csm_nexusadv_offs` | `+0x158` | `+0x168` |
| `csm_off[0]` base | `+0x160` | `+0x170` |
| `csm_off[0].csm_md_offs` | `+0x168` (`stur x8, [x19, #-8]`) | `+0x178` (`stur x8, [x19, #-8]`) |
| `max_rings` overflow guard | `0x0fff_ffea` (`*16 + 0x160 <= 2^32`) | `0x0fff_ffe9` (`*16 + 0x170 <= 2^32`) |

`k22` `ch_schema_init` already `bzero`s the entire allocated schema region before writing fields, so growing the header by `+0x10` leaves `+0x118..+0x127` zeroed with no code cave required.

---

## 3. Semantic Fix: `KernelHybridSkywalkSchemaResolver`

Created:
- `Sources/Liter8Core/Resolvers/Kernel/KernelHybridSkywalkSchemaResolver.swift`
- `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridSkywalkSchemaResolverTests.swift`

Emits **32** in-place 4-byte edits with zero hardcoded offsets and zero overlaps with the existing 590 records in `work-d331pap-hybrid27/patch-records/boot-kernel.json`:

1. **`ch_schema_init` (`0x01400200..0x014008b4`, 21 edits):**
   - `0x01400200`: `9105829a -> 9105c29a` (`add x26, x20, #0x160 -> #0x170`)
   - `0x01400218`: `b9011a9b -> b9012a9b` (`str w27, [x20, #0x118] -> #0x128`)
   - `0x01400228`: `b9011e99 -> b9012e99` (`str w25, [x20, #0x11c] -> #0x12c`)
   - `0x0140022c`: `91046288 -> 9104a288` (`add x8, x20, #0x118 -> #0x128`)
   - `0x01400238`: `b9012288 -> b9013288` (`str w8, [x20, #0x120] -> #0x130`)
   - `0x01400240`: `b9012a88 -> b9013a88` (`str w8, [x20, #0x128] -> #0x138`)
   - `0x01400248`: `b9012688 -> b9013688` (`str w8, [x20, #0x124] -> #0x134`)
   - `0x0140024c`: `52800248 -> 52800268` (`mov w8, #0x12 -> #0x13`)
   - `0x01400694`: `f9009d48 -> f900a548` (`str x8, [x10, #0x138] -> #0x148`)
   - `0x0140069c`: `b9014148 -> b9015148` (`str w8, [x10, #0x140] -> #0x150`)
   - `0x014006a4`: `b9014548 -> b9015548` (`str w8, [x10, #0x144] -> #0x154`)
   - `0x014006b8`: `f900a548 -> f900ad48` (`str x8, [x10, #0x148] -> #0x158`)
   - `0x014006d0`: `9105a113 -> 9105e113` (`add x19, x8, #0x168 -> #0x178`)
   - `0x01400848`: `f900a55f -> f900ad5f` (`str xzr, [x10, #0x148] -> #0x158`)
   - `0x0140084c`: `b9015148 -> b9016148` (`str w8, [x10, #0x150] -> #0x160`)
   - `0x01400860`: `f9009948 -> f900a148` (`str x8, [x10, #0x130] -> #0x140`)
   - `0x0140086c`: `f900995f -> f900a15f` (`str xzr, [x10, #0x130] -> #0x140`)
   - `0x01400870`: `b9012d48 -> b9013d48` (`str w8, [x10, #0x12c] -> #0x13c`)
   - `0x01400888`: `f900ad48 -> f900b548` (`str x8, [x10, #0x158] -> #0x168`)
   - `0x014008a0`: `b9412908 -> b9413908` (`ldr w8, [x8, #0x128] -> #0x138`)
   - `0x014008b4`: `d1058129 -> d105c129` (`sub x9, x9, #0x160 -> #0x170`)
2. **Inlined `ch_schema_fini` #1 (`0x013ffbd0..0x013ffbdc`, 3 edits):** `0x013ffbd0`, `0x013ffbd4`, `0x013ffbdc`.
3. **Inlined `ch_schema_fini` #2 (`0x01400ba4..0x01400bb8`, 3 edits):** `0x01400ba4`, `0x01400ba8`, `0x01400bb8`.
4. **`nx_*_prov_mem_new` sizing + `max_rings` overflow guard (5 edits):**
   - `0x014088ac`: `529ffd48 -> 529ffd28` (`mov w8, #0xffea -> #0xffe9`, matching `k24` `0x038088c4`)
   - `0x014088c0`, `0x0140cc58`, `0x0143f9e0`, `0x01442210`: `11058108 -> 1105c108` (`add w8, w8, #0x160 -> #0x170`, matching `k24` `0x038088d8`, `0x03810970`, `0x03853be4`, `0x03856bb0`)

Non-targets audited and excluded:
- `0x013eea30` (`addv.4s` SIMD compare, unrelated).
- `0x013eee9c`, `0x013ef364`, `0x013ef584`, `0x013f06dc` (`skmem_arena_nexus.ar_regions[]`, unrelated).
- `0x01413704`, `0x01413b1c`, `0x01413c70`, `0x0141a244` (stack `[sp, #0x68]` packet/stat pointers, not `ch->ch_schema`).
- `0x0140a750` (`adrp+add` immediate, unrelated).

Idempotency & fail-closed guards:
- Every one of the 32 edits must agree on either clean (`0x12`, `+0x118..+0x168`, `0x160`, `0xffea`) or already-updated (`0x13`, `+0x128..+0x178`, `0x170`, `0xffe9`) state. Mixed states fail closed.
- Exact `ch_schema_fini` count `== 2`, exact provider sizing count `== 4`, exact `max_rings` count `== 1`. `24B156` `kc24.bin` fails closed.
- Non-hybrid `boot-sep` (`274` records on `22H390`) is untouched.

---

## 4. Secondary Findings (Cross-Track / Non-P0)

1. **`necp_application_find_policy_match_internal` delegation denial (`266` lines in 12 s across `cloudd`, `geod`, `dasd`, `maild`, `com.apple.WebKit`) & `mDNSResponder` `SO_DELEGATED_UUID` (2x) / `SO_DELEGATED` (8x) `[13: Permission denied]`:**
   - Cross-reference Track 5 (`#13`): `KernelHybridSandboxResolver` clearing `SB_GRANT` causes `Sandbox` `mpo_priv_grant` to return `EPERM (1)` for all non-root callers (`_mdnsresponder`, `_trustd`, `_wireless`, `mobile`). Track 5 is authoring `KernelHybridPrivGrantResolver.swift`. Do **not** weaken `priv_check_cred`.
   - `mDNSResponder` still completes DNS queries cleanly despite `SO_DELEGATED[_UUID]` errors.
2. **`bluetoothd[1058]` PCIe Skywalk HCI transport failure (`reason=1214`):**
   - `PCIe Skywalk failed to create HCI transport` / `context="PCIe Skywalk transport creation failed"` — very likely downstream of the same `struct __user_channel_schema` ABI break (Track 2 owns BT; re-check after flashing this fix).
3. **Read-only CLI stats ABI drift (non-blocking):**
   - `skywalkctl flow-switch`: `Error, mismatching sk_stats_flow_switch, quit`
   - `skywalkctl channel-stats`: `skywalk verbose sysctl unavailable`
   - `netstat -an`: `netstat: sysctl: net.route.pcblist for len: No such file or directory`
4. **`nw_path_necp_check_for_updates Failed to copy updated result (3)` (`22` `<Debug>` lines):**
   - Logged while path evaluation still succeeds (`satisfied (Path is satisfied), interface: en0[802.11]`). Re-check after both this Skywalk fix and Track 5's `mpo_priv_grant` fix.

---

## 5. Shared-File Wiring Needed (NOT Edited by Track 1)

- `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift` (inside `KernelBootHybridSEPResolver.resolve`, after line 192 `KernelHybridPosixSpawnResolver().resolve(in: image)`):
  ```swift
  + KernelHybridSkywalkSchemaResolver().resolve(in: image)
  ```
- `Sources/Liter8CLI/Support.swift`:
  - Map `"hybrid-skywalk-schema": KernelHybridSkywalkSchemaResolver.name` after `"hybrid-posix-spawn"` (line 61).
  - Add `case KernelHybridSkywalkSchemaResolver.name:` calling `try options.requireNoTuning(resolver: name)` and `try KernelHybridSkywalkSchemaResolver().resolve(in: image)` after `KernelHybridPosixSpawnResolver.name` (line 297).
- `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift`:
  - Update `KernelBootHybridSEPResolver` expected count from `590` to `622` (`+32`, or plus Track 5's count if combined) at lines 607 and 622, and optionally add `"kernel.hybrid-skywalk-schema.init.csm-ver"` to `requiredID`.

---

## 6. Verification & Unverified Hardware Scope

- **Unit & exact-firmware tests (exit codes read directly; no pipe through `tail`):**
  - `swift test --scratch-path /tmp/l8-build-net --filter KernelHybridSkywalkSchemaResolverTests` -> **exit 0** (`Executed 7 tests, with 0 failures (0 unexpected) in 2.931 seconds`).
  - `swift test -c release --scratch-path /tmp/l8-build-net --filter KernelHybridSkywalkSchemaResolverTests` -> **exit 0** (`Executed 7 tests, with 0 failures (0 unexpected) in 0.248 seconds`; real `22H390` resolve+apply+re-resolve+idempotent re-apply `0.169 s`, real `24B156` fail-closed `0.078 s`).
  - Overlap check against `work-d331pap-hybrid27/patch-records/boot-kernel.json` (`590` records): **`0` overlaps**.
  - Verified `git status --short` shows only the 3 new Track 1 files created; no shared files modified.
- **Hardware / unverified items (require flash + reboot by coordinator):**
  1. `os_channel_create` succeeding on `en0` flowswitch and `skywalkctl channel` showing userland ports (Safari, App Store, `cloudd`, `maild` connecting).
  2. `user_channel_ring`, slot, buflet, and packet metadata header layouts past `csm_off[]` between `22H390` and `24B156` (ring object size `0x60` is verified identical; per-field ring/slot layout was not exhaustively diffed statically — any post-fix `brk` or packet corruption in `_os_channel_init_ring` / `channel_sync` will discriminate immediately).
  3. Whether `bluetoothd` PCIe Skywalk HCI transport advances past `reason=1214` once `struct __user_channel_schema` matches `24B156`.
  4. Whether `mDNSResponder` / `cloudd` / `maild` delegation errors clear once Track 5's `KernelHybridPrivGrantResolver` is also wired.
