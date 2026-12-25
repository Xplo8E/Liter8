# Hybrid27 Round 5 — Track 5: Discord Post-Login Loading & Skywalk TCP Sysctls ABI Mismatch

Date: 2026-12-19  
Target: `iOS 27.2.1` (`24B156`) userland on `iOS 18.7.12` (`22H390`) kernel, `iPhone11,6` (`d331pap`)  
Boot baseline under test: 964-record `boot-hybrid-sep`

## 1. Executive Summary

- **Symptom:** Discord logs in cleanly and then remains on loading skeletons indefinitely.
- **Root cause (P0, system-wide across all Skywalk userland TCP clients):** Both `22H390` and `24B156` initialize `g_sk_sysctls[0x000]` to version **`3`** (shared read-only via `ska.system.sysctl.<proc>.<pid>` / `nw_path_get_sysctls_region()`), even though `24B156` changed the struct layout:
  - `22H390` places `win_scale_factor` (**`3`** live on device) at **`+0x0b8`** and `keepinit` (`75000` ms) at `+0x0bc`.
  - `24B156` collapsed `ecn_initiate_out` (`0x05c`) and `ecn_negotiate_in` (`0x060`) into a single `ecn` (`1`) at `0x05c`, shifting `0x064..0x0ec` down by `-4` bytes so `24B156` `libusrtcp.dylib` reads **`keepinit` at `+0x0b8`**, **`keepidle` at `+0x0bc`**, **`keepintvl` at `+0x0c0`**, and **`keepcnt` at `+0x0c4`**.
  - Consequently, `24B156` `libusrtcp.dylib` interprets `win_scale_factor = 3` as **`tcp_keepinit = 3 ms`** and aborts virtually every outbound TCP connection with `ETIMEDOUT (60)` in **~0.27–4.05 ms**, tens of milliseconds before the peer's `SYN-ACK` arrives to `state=CLOSED`.
- **Why Discord login succeeds while channels stay on skeletons:**
  - `https://discord.com/api/v9/*` and `https://cdn.discordapp.com/` advertise `alt-svc: h3=":443"; ma=86400`, routing over QUIC/HTTP/3 via `libquic.dylib` (which does **not** import `_nw_path_get_sysctls_region`).
  - `https://gateway.discord.gg/` advertises **no** `alt-svc: h3` header, so the Gateway WebSocket runs over TCP+TLS via `libusrtcp.dylib` and dies before Cloudflare's `SYN-ACK` returns.
- **Cross-track impact:** Directly explains Track 6 (`#10`) Weather/`geod` `-1001` timeouts and `98.7%` userland TCP connection failures across `nsurlsessiond`, `trustd`, `geod`, `maild`, `passd`, `cloudd`, and `akd`.
- **Fix:** Added semantic resolver `KernelHybridSkywalkSysctlsResolver` (`190` guarded 4-byte records, `118`-word / `472`-byte cave strictly inside `com.apple.kernel.__TEXT_EXEC,__text` at `0xe4b398..0xe4b570`). Non-hybrid `boot-sep` remains unchanged at **`274`** records. `boot-hybrid-sep` composes cleanly at **`1154`** records with **`0`** overlaps.

## 2. Live Device Evidence

### 2.1 Skywalk `en0` Aggregate & Per-Process Counters

Captured over SSH (`r5_ssh.sh`) via `skywalkctl netstat -s -U 933843B1-ECBC-42B7-A009-EF7275C20D3E` (log: `/tmp/r5_t5_en0_stats.txt`):

- `<Closed Port Stats>` (`en0`):
  - `ConnInit`: `13293`
  - `ConnEst`: `167` (**98.7%** failure rate)
  - `ConnClosed`: `13286`
  - `EConnDrop`: `13101`
  - `KATO`: `13121`
  - `KADrop`: `13101`
  - `quic`: `SndTotalPkt = 4229`, `RcvTotalPkt = 5069` (HTTP/3 healthy)
- Per-process TCP stats (`en0`):

| Process | `ConnInit` | `ConnEst` | `ConnClosed` | `EConnDrop` | `KATO` | `KADrop` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `nsurlsessiond.190` | 743 | 0 | 743 | 742 | 742 | 742 |
| `geod.180` | 101 | 0 | 101 | 101 | 101 | 101 |
| `trustd.141` | 46 | 2 | 45 | 44 | 45 | 44 |
| `maild.468` | 20 | 1 | 19 | 19 | 37 | 19 |
| `cloudd.169` | 9 | 0 | 9 | 9 | 9 | 9 |
| `passd.91` | 7 | 2 | 7 | 5 | 5 | 5 |
| `akd.222` | 2 | 0 | 2 | 2 | 2 | 2 |

(Note: `maild.468` recorded `KATO = 37` on its single established connection because shifted `keepidle`/`keepintvl`/`keepcnt` also corrupted keepalive timers.)

### 2.2 Live `idevicesyslog` Timings (Redacted)

From `/tmp/r5_t5_tcp_syslog.txt` (`geod(libusrtcp.dylib)[180]`):

- `C172.1.1.1:3`: `SYN` `.248940` -> `tcp signal error: 60` `.252832` (**3.892 ms**) -> `SYN-ACK` `.304092` (**55.152 ms**, `state=CLOSED`)
- `C172.1.1.2:3`: `SYN` `.258010` -> `tcp signal error: 60` `.261949` (**3.939 ms**) -> `SYN-ACK` `.313373` (**55.363 ms**, `state=CLOSED`)
- `C172.1.1.3:3`: `SYN` `.268692` -> `tcp signal error: 60` `.272630` (**3.938 ms**) -> `SYN-ACK` `.293388` (**24.696 ms**, `state=CLOSED`)
- `C172.1.1.4:3`: `SYN` `.279091` -> `tcp signal error: 60` `.283077` (**3.986 ms**) -> `SYN-ACK` `.350078` (**70.987 ms**, `state=CLOSED`)

Track 6 (`#10`) independently measured 247 `tcp_output flags=[S]` and 257 `tcp signal error: 60` events with median **3.4 ms** (min **0.27 ms**).

### 2.3 Live `sysctl net.inet.tcp` Values

From `/tmp/r5_t5_live_vals.txt`:

- `net.inet.tcp.keepinit: 75000`
- `net.inet.tcp.keepidle: 7200000`
- `net.inet.tcp.keepintvl: 75000`
- `net.inet.tcp.keepcnt: 8`
- `net.inet.tcp.win_scale_factor: 3`
- `net.inet.tcp.ecn_initiate_out: 2`
- `net.inet.tcp.ecn_negotiate_in: 2`
- `net.inet.tcp.now_init: 240879194`
- `net.inet.tcp.microuptime_init: 77580488`

### 2.4 Discord Endpoint HTTP/3 Advertisement

Verified via `curl -sSI --max-time 5`:

- `https://discord.com/api/v9/experiments` -> `HTTP/2 200`, `alt-svc: h3=":443"; ma=86400`
- `https://cdn.discordapp.com/` -> `HTTP/2 403`, `alt-svc: h3=":443"; ma=86400`
- `https://gateway.discord.gg/` -> `HTTP/2 404` (**no** `alt-svc: h3` header)

Note: An earlier `netprobe` binary could not be uploaded cleanly via `r5_ssh.sh` stdin; live `skywalkctl`, `idevicesyslog`, `sysctl`, and static binary analysis already conclusively proved the defect.

## 3. Static Binary Analysis (`22H390` vs `24B156`)

### 3.1 `24B156` Userland Consumers

Extracted from `dyld_shared_cache_arm64e`:

- `nm -u libquic.dylib | grep -c nw_path_get_sysctls_region` -> **`0`** (QUIC/HTTP/3 does not read the shared TCP sysctls region).
- `nm -u libusrtcp.dylib | grep nw_path_get_sysctls_region` -> **`_nw_path_get_sysctls_region`**.
- `libusrtcp.dylib` reads `_sysctls` directly at fixed offsets:
  - `_tcp_connect` (`0x23e7e7d54`): `keepinit` at `+0x0b8`
  - `_tcp_keepalive_reset` (`0x23e7d4bb0`): `keepidle` at `+0x0bc`
  - `_tcp_timers` (`0x23e7b23ec/400`): `keepcnt` at `+0x0c0`, `keepintvl` at `+0x0c4`
  - Maximum real `_sysctls` offset observed in `libusrtcp.dylib`: `0x1ec`

### 3.2 `sk_sysctls_init` Layout Divergence (Both Version `3`)

| Range / Field | `22H390` (`0xfffffff008196b38`, 86 fields) | `24B156` (`0xfffffff00a55f714`, 124 fields) | Action |
| --- | --- | --- | --- |
| `0x000` | version `3` | version `3` | Kept (protected as `0xFF` in remap table) |
| `0x004..0x058` | 22 fields (`bg_target_qdelay..ecn_setup_percentage`) | Identical | Unchanged |
| `0x05c..0x060` | `ecn_initiate_out`, `ecn_negotiate_in` | `ecn` (`1`) at `0x05c` | NOP old stores; write `ecn = 1` in cave |
| `0x064..0x0ec` | `packetchain..recvspace` (incl. `win_scale_factor` `0x0b8`, `keepinit` `0x0bc`, `keepidle` `0x0c0`, `keepintvl` `0x0c4`, `keepcnt` `0x0c8`) | Shifted `-4` (`0x060..0x0e8`) | Remapped in place |
| `0x0f0..0x0f4` | `microuptime_init`, `now_init` | Removed | NOP in `sk_sysctls_init` + NOP `tcp_init` `stp` (`0x11f60b8`) |
| `0x0f8` | `challengeack_limit` | `0x0ec` | Remapped in place |
| `0x0fc` | `do_rfc5961` | Removed | NOP |
| `0x100..0x10c` | `init_rtt_from_cache..ack_compression_rate` | `0x0f0..0x0fc` | Remapped in place |
| `0x110` | `do_better_lr` | Removed | NOP |
| `0x114..0x118` | `cubic_minor_fixes`, `cubic_rfc_compliant` | `0x100..0x104` | Remapped in place |
| `0x11c..0x124` | `aggressive_rcvwnd_inc`, `ack_strategy`, `flow_control_response` | Removed | NOP |
| `0x128..0x14c` | `randomize_timestamps..rack` | `0x108..0x12c` | Remapped in place |
| `0x150..0x158` | `l4s`, `link_heuristics_flags`, `link_heuristics_rto_min` | `0x138..0x140` | `0x150`/`0x154` remapped; `0x158` branches to cave |
| New fields | — | 47 new fields (`0x05c`, `0x130..0x134`, `0x144..0x1f0`): 42 non-zero + 5 zero (`0x150`, `0x154`, `0x15c`, `0x164`, `0x168`) | 42 non-zero initialized by cave loop; 5 remain zero in zeroed `0x4000`-byte region |

### 3.3 All 11 `g_sk_sysctls` References in `22H390`

`g_sk_sysctls` is allocated as `0x4000` bytes (large enough for `24B156`'s `0x1f4`-byte snapshot). All 11 references inside `com.apple.kernel.__TEXT_EXEC,__text` are classified explicitly (any unexpected count or shape fails closed):

1. Allocation store (`str x0, [xP, #slot]`): untouched.
2. `sk_sysctls_init` load: untouched (stores rewritten inside the function).
3. Region descriptor copy (`str xBase, [x19, #0x178]`): untouched.
4. Four direct dropped-field mirror writes (NOP'd):
   - `0x11f60b8`: `tcp_init` `stp w9, w8, [x10, #0xf0]` (`microuptime_init`, `now_init`, which live-clobbered `init_rtt_from_cache`/`autotunereorder` with `77580488`/`240879194`)
   - `0x11ee688`, `0x11ee7ec`: `str w8, [x9, #0x5c]` (`ecn_initiate_out`)
   - `0x11ee828`: `str w8, [x9, #0x60]` (`ecn_negotiate_in`)
5. Four dynamic `sysctl` mirror-write handlers (routed through cave remap trampolines):
   - `0x1193288` (Variant A, `ldr wS1, [xPtr]; str wS1, [xBase, xS0, lsl #2]`, `offReg=w20`, `baseReg=x8`, `ptrReg=x19`)
   - `0x11ff1b8` (Variant B with `mov w0, #0`, `offReg=w20`, `baseReg=x9`, `valReg=w8`)
   - `0x11ff28c` (Variant B with `mov w0, #0`, `offReg=w19`, `baseReg=x9`, `valReg=w8`)
   - `0x1207c20` (Variant B without `mov w0, #0`, `offReg=w19`, `baseReg=x9`, `valReg=w8`)

## 4. Compatibility Fix (`KernelHybridSkywalkSysctlsResolver`)

- **Semantic discovery (zero hardcoded runtime offsets):**
  1. Locates `"failed to allocate global sysctls region @%s:%d\0"`, its unique `ADRP+ADD` xref, and the `mov w9, #0x4000; str; cbz; bl` sequence to recover `g_sk_sysctls`, size slot, and `sk_sysctls_init`.
  2. Verifies version `3` and all 86 contiguous `str w9, [x8, #imm]` stores alongside their exact decoded `struct sysctl_oid` name strings (fails closed on any rename/reorder).
  3. Verifies exact 11 `g_sk_sysctls` references, register non-collision against trampoline scratch registers (`x9/x10/x11`), and uniform all-or-nothing clean vs patched state (excluding the 22 unchanged `0x004..0x058` fields from patch-state classification so re-resolution is idempotent).
  4. For Variant B handlers preceded by `mov w0, #0` (`0x11ff1b8`, `0x11ff28c`), requires and branches back to the `mov w0, #0` instruction immediately before `<done>` so both remapped and skipped/dropped writes return `0`.
- **Cave placement (strictly inside `com.apple.kernel.__TEXT_EXEC,__text` `0xe44000..<0x1629bcc`):**
  - `headSlackWords = 2560`, `tailReserveWords = 640`, `shimWordCount = 118` (`472` bytes).
  - Resolved cave on `22H390`: **`0xe4b398..0xe4b570`** (nearest neighbors in active `964`-record `boot-kernel.json`: `0xe4b0e0` below, `0xe4bed4` above).
  - Contains: 9-word defaults init loop + 42 packed `(off16, val16)` entries + 22-word (`87`-entry + 1 pad byte) `UInt8` remap table (`0xFF` = skip) + 12-word Variant A trampoline + 3x 11-word Variant B trampolines.
- **Record breakdown (190 total):** 54 shifted stores + 9 dropped-field NOPs + 1 tail branch + 4 direct dropped-write NOPs + 4 dynamic handler branches + 118 cave words.
- **Key resolved sites on `22H390`:**
  - `kernel.hybrid-skywalk-sysctls.init.keepinit`: `0x1192f08` (`09bd00b9` -> `09b900b9`)
  - `kernel.hybrid-skywalk-sysctls.init.tail-branch`: `0x1193214` (`095901b9` -> `61e0f217`)
  - `kernel.hybrid-skywalk-sysctls.handler-0.branch`: `0x1193288` (`e903142a` -> `8de0f217`)
  - `kernel.hybrid-skywalk-sysctls.handler-1.branch`: `0x11ff1b8` (`ea03142a` -> `cd30f117`)
  - `kernel.hybrid-skywalk-sysctls.handler-2.branch`: `0x11ff28c` (`ea03132a` -> `a330f117`)
  - `kernel.hybrid-skywalk-sysctls.handler-3.branch`: `0x1207c20` (`ea03132a` -> `490ef117`)
  - `kernel.hybrid-skywalk-sysctls.direct.ecn-out-0x11ee688`: `0x11ee688` (`285d00b9` -> `1f2003d5`)
  - `kernel.hybrid-skywalk-sysctls.direct.ecn-out-0x11ee7ec`: `0x11ee7ec` (`285d00b9` -> `1f2003d5`)
  - `kernel.hybrid-skywalk-sysctls.direct.ecn-in-0x11ee828`: `0x11ee828` (`286100b9` -> `1f2003d5`)
  - `kernel.hybrid-skywalk-sysctls.direct.tcp-init-time-f0`: `0x11f60b8` (`49211e29` -> `1f2003d5`)
- **Cross-track disjointness:**
  - `0` overlaps with live `964`-record `work-d331pap-hybrid27/patch-records/boot-kernel.json`.
  - Disjoint from Track 7 (`#11`) `KernelHybridSkywalkPbufpoolResolver` (`0x014593f4`).
  - Disjoint from Track 8 (`#16`) `KernelHybridVMFlagsResolver` (`0x00f4a528`, `0x00fa20d8`, `0x00fa213c`, `0x00fa26c4`, `0x00fa2728`).
- **Two bugs caught and fixed before final test pass:**
  1. `states` previously included the 22 unchanged fields (`0x004..0x058`), causing idempotent re-resolve to report mixed `.clean`/`.patched` state. Fixed by inspecting only fields with `newOff != oldOff`.
  2. `handler-1` (`0x11ff1b8`) and `handler-2` (`0x11ff28c`) previously jumped past `mov w0, #0`; fixed to require and target `doneOffset - 4` (`0x52800000`).

### Wired Files in This Workspace

- Created:
  - `Sources/Liter8Core/Resolvers/Kernel/KernelHybridSkywalkSysctlsResolver.swift`
  - `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridSkywalkSysctlsResolverTests.swift`
  - `docs/research/2026-12-19-hybrid27-round5-discord-network.md`
- Modified (minimal 1–3 line wiring):
  - `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift` (`KernelBootHybridSEPResolver` only; non-hybrid `boot-sep` untouched)
  - `Sources/Liter8CLI/Support.swift` (`"hybrid-skywalk-sysctls"` group entry and dispatch case)
  - `Sources/Liter8CLI/PatchCommands.swift` (CLI help listing)
  - `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift` (`964 -> 1154`, added `"kernel.hybrid-skywalk-sysctls.init.keepinit"`)

## 5. Verification Results (Direct Exit Codes)

- `swift test -c release --scratch-path /tmp/liter8-build-t5 --filter "KernelHybridSkywalkSysctlsResolverTests|KernelHybridSkywalkMetadataResolverTests|KernelHybridSkywalkSchemaResolverTests"` (log `/tmp/r5_t5_test7.log`):
  - **`TEST_RC=0`** — **23/23 executed, 0 failures, 0 skipped** (`13.016 s`):
    - `KernelHybridSkywalkMetadataResolverTests`: 8/8 passed
    - `KernelHybridSkywalkSchemaResolverTests`: 7/7 passed
    - `KernelHybridSkywalkSysctlsResolverTests`: 8/8 passed (incl. real `22H390`: `190` records, cave bounds in `0xe44000..<0x1629bcc`, remap table byte checks, `handler #1`/`#2` returning via `mov w0, #0`, idempotent re-resolve & re-apply, `KernelBootWithSEPResolver == 274`, `KernelBootHybridSEPResolver == 1154` with `0` overlaps; real `24B156` fail-closed; synthetic missing anchor, renamed oid, mixed state, extra global ref).
- `git diff --check`: **`DIFF_CHECK_RC=0`**.
- CLI `resolve`: `/tmp/liter8-build-t5/release/liter8 resolve kernel hybrid-skywalk-sysctls .../kernelcache.release.iPhone11,2_4_6 --json` -> **`CLI_RC=0`**, `190` records, `0` overlaps with live `964`-record `boot-kernel.json`.
- **Not run:** `ReleaseFixtureTests` (`LITER8_FIXTURE_ROOT` not configured in shell; `KernelBootHybridSEPResolver` `1154` composition was directly tested against the real `22H390` kernelcache inside `KernelHybridSkywalkSysctlsResolverTests`).

## 6. Secondary Findings & Unverified Hardware Items

- **Unverified on device (requires boot kernelcache rebuild + reboot):**
  - Confirm Discord Gateway WebSocket connects and loads guild/channel content instead of skeletons.
  - Re-check `skywalkctl netstat -s -U <en0-uuid>` (`ConnEst` ratio, `EConnDrop`, `KATO`, `KADrop`) and `Weather`/`geod`/`nsurlsessiond`/`trustd` TCP success.
  - Test dynamic `sysctl` mirror write behavior on a harmless field (or observe no crash/regression under live Wi-Fi roam/reconnect).
  - Verify `24B156` `libusrtcp.dylib` behavior with `24B156`'s 42 new default values (`ecn=1`, `prr=1`, `rbbr_*`, `throttle_be=1`) on `22H390`'s kernel Skywalk stack.
- **Secondary unrelated issues observed (out of scope for Track 5):**
  - `Discord-2026-12-19-150427.ips`: `EXC_BAD_ACCESS` / `SIGSEGV` in `-[CALayer actionForKey:]` (`far=0x4800000001eeb6da`, likely PAC/pointer-auth issue) from PID 755 (prior launch; current PID 1333 was alive/idle).
  - `skywalkctl flow-switch`: `Error, mismatching sk_stats_flow_switch, quit` (`0xc40` vs `0xc50`, already documented in Round 4).
- **Deployment requirement:** **Boot kernelcache rebuild + reboot required.** **SSHRD rootfs deploy NOT needed.**
