# Round 4 Hybrid iOS 27.2.1 (`24B156`) on `22H390` (`iPhone11,6` / `d331pap`) Latent Crash & ABI Audit

- **Date:** 2026-12-19
- **Track:** Track 6 (`deep-latent-crashes`)
- **Primary device evidence:** Pulled CrashReporter corpus (`440` `.ips` files in `ips_all`; `196` from the `2026-12-19-13*` 744-record boot, `145` from earlier `2026-12-19-05*..11*` boots), full system stackshots (`Bridge-2026-12-19-134340.ips`, `Preferences-2026-12-19-133038.ips`, `Preferences-2026-12-19-134328.ips`, `WeatherPoster-2026-12-19-134454.ips`), and `work-d331pap-hybrid27/patch-records/boot-kernel.json` (`744` records).
- **Static firmware evidence:** `22H390` `kernelcache.release.iPhone11,2_4_6`, `24B156` `kc24.bin`, `24B156` extracted `libdispatch.dylib`, `libsystem_kernel.dylib`, `LocationSupport`, `IDS`, read-only mounted `22H390` OS (`094-32673-046.dmg`) and `24B156` OS/cryptex (`141-09290-223.dmg`, `141-10319-234.dmg`), and iOS 18.1 simulator `libdispatch.dylib` (comparison reference).
- **Constraint check:** No shared wiring files edited (`KernelPlanResolvers.swift`, `PatchCommands.swift`, `FirmwareWorkflowRunner.swift`, `Package.swift`, `device/sshrd_provision.sh`, `scripts/device_hybrid_provision.py`), non-hybrid `boot-sep` (`274` records on `22H390`) untouched, no hardcoded runtime offsets, device not rebooted/erased.

---

## 1. Executive Summary

| Priority | Finding | Scope / Count | Root Cause Status | Fix / Owner |
| --- | --- | --- | --- | --- |
| **P0** | **`EVFILT_WORKLOOP` `NOTE_WL` bit 9 (`0x200`) missing in `22H390` XNU** (`locationd` `Cohort:0` crashes) | **25 crashes** across all `2026-12-19` boots (incl. `locationd-2026-12-19-133922.ips` on the 744-record boot) + `2x` `cpu_resource` + `1x` `Heartbeat underflow` | **Confirmed via `kc22` vs `kc24` and `libdispatch` disassembly** (`24B156` `libdispatch` sends `fflags=0x388`, `ext[1]=0x30_fffffffe`; `kc22` lacks `kc24` bit-9 handling in all 4 callbacks) | **New `KernelHybridWorkloopFlagResolver.swift`** (`34` records) + unit & exact-`22H390` tests (pending coordinator wiring + hardware boot verification) |
| **P0** | **`os_channel_init_ring` metadata type/subtype mismatch** | **180 / 196 (91.8%)** of `13*` crashes (`148x` `+264` `csm_md_subtype`, `32x` `+228` `csm_md_type`) | **Confirmed** (`24B156` `libsystem_kernel.dylib` requires `[x10+0x150] == 2` and `[x10+0x154] == 2`; device reports `x8 = 1`) | Cross-track: **Track 1** (`net-skywalk-crash`, notified in board `#8`) |
| **P1** | **`Bridge`, `Preferences`, `Photos`, `WeatherPoster` watchdogs (`0x8BADF00D`)** | `Preferences` (`4x` bug 509 + `2x` `EXC_CRASH`), `Bridge` (`1x` bug 509), `Photos` (`1x` `EXC_CRASH`), `WeatherPoster` (`1x` bug 509 + `2x` `EXC_CRASH`) | **Confirmed downstream of Track 1** (`Bridge` + `Preferences` block in `CoreBluetooth:-[CBXpcConnection _sendBarrier]` with `bluetoothd` dead after `16x` `+228` crashes; `Photos` blocks in `GeoServices` lock with `geod` dead after `11x` `+264` crashes; `WeatherPoster` blocks in `XPCSession.sendSync`) | Cleared by Track 1 fix (re-test after Skywalk fix) |
| **P1** | **`AegirPoster` pointer corruption (`134444`, `134449`) & `Discord-133753`** | `2x` `AegirPoster`, `1x` `Discord` | Separate userland memory corruption (also investigated by Track 3 `#10`) | Cross-track: Track 3 / Track 1; no speculative patch |
| **P2** | **`usermanagerd` empty persona list & `type 4 / type 6` lookups** | `usermanagerd` alive (`pid 113`, `0` crashes in `24B156`); `launchd` polls types `4`/`6` | **Confirmed `22H390` kernel supports persona types `1..8`** (`persona_init_begin` `0xfffffff008323ef8`); `sys_persona` (syscall `494`) ABI matches (`0x158`/`0x15c`, `0x200` max IDs). Not a kernel cap! | Cross-track: Track 5 (`personaalloc` / `l8roothidehooks`) |
| **Info** | **`ResetCounter-2026-12-19-132908.ips`** | `1x` bug `115` | `Boot faults: wdog,reset_in1`, `Reset count: 0`, `Boot failure count: 1` (pre-boot watchdog reset preceding the `13:29` boot) | Informational |

---

## 2. Complete Triage of `2026-12-19-13*` `.ips` Corpus (196 Files, 744-Record Boot)

Verified `work-d331pap-hybrid27/patch-records/boot-kernel.json` contains `744` records, including both `kernel.hybrid-skywalk-schema.*` (`32` records) and `kernel.hybrid-priv-grant.*` (`122` records). Comparing `13*` against earlier `05*..11*` boots confirms:
- `terminusd` (`9x` `SIGTRAP` in Round 3) -> **`0` crashes** after `KernelHybridPrivGrantResolver`.
- `chronod` (`24x` in earlier boots) -> **`0` crashes** in `13*`.
- `contextstored` (`14x` in earlier boots) -> **`0` crashes** in `13*`.
- `healthappd` (`3x`) / `callservicesd` (`1x`) -> **`0` crashes** in `13*` (all earlier `replicatord` `16x`, `contextstored` `14x`, `chronod` `18x`, `healthappd` `3x`, and `callservicesd` `1x` `EXC_CRASH` were `QuartzCore::query_displays()` aborts prior to display warmup).

### 2.1 Track 6 Processes — `os_channel_init_ring` Breakdown (180 / 196 Total Across All Procs)

Every `13*` crash in the following Track 6 processes hit `libsystem_kernel.dylib:os_channel_init_ring` (`24B156` disassembly at `0x23cbd2600..0x23cbd26e4`):
- **Offset `+264` (`0x23cbd26e4`, `asi: "Metadata subtype unknown"`, `ldr w8, [x10, #0x154]; cmp w8, #2`, observed `x8 = 1`):** `148` crashes total (`remoted: 16`, `geod: 11`, `WeatherWidget: 9`, `replicatord: 9`, `intelligenceflowd: 6`, `amsengagementd: 4`, `mobileassetd: 4`, `parsecd: 3`, `remotepairingdeviced: 3`, `Weather: 2`, `appleaccountd: 2`, `com.apple.NeighborhoodActivityConduitService: 2`, `itunescloudd: 2`, `weatherd: 2`, `NewsToday2: 1`, `StocksWidget: 1`, `captiveagent: 1`, `cloudtelemetryd: 1`, `com.apple.Safari.SafeBrowsing.Service: 1`, `featureaccessd: 1`, `icloudmailagent: 1`, `kbd: 1`, `maild: 1`, `passd: 1`, `photoanalysisd: 1`, `transparencyd: 1`, `webprivacyd: 1`, plus Track 1/3 network procs `networkserviceproxy: 17`, `apsd: 12`, `mDNSResponder: 11`, `cloudd: 10`, `amsaccountsd: 2`, `appstored: 2`, `Discord: 1`, `MobileSafari: 1`, `SpringBoard: 1`, `trustd: 1`).
- **Offset `+228` (`0x23cbd26c0`, `asi: "Metadata type unknown"`, `ldr w8, [x10, #0x150]; cmp w8, #2`, observed `x8 = 1`):** `32` crashes total: `bluetoothd: 16` and `identityservicesd: 16`.

Reported immediately to `@net-skywalk-crash` in board post `#8`. No files owned by Track 1 were modified.

### 2.2 Remaining 16 Non-Skywalk `13*` Files

| File(s) | Count | Root Cause / Evidence |
| --- | --- | --- |
| `locationd-2026-12-19-133922.ips` | 1 | `EXC_BREAKPOINT` (`esr = 0xf200c472`, PAC DA trap) at `libdispatch.dylib:_dispatch_lane_serial_drain+212` on `Cohort:0`; `x25 = 0x16ff455e0` (`CLClientManagerSilo` `stack_top - 0x2a20`). Same defect family as 24 earlier `locationd` crashes (Section 3). |
| `Bridge-2026-12-19-134340.ips` (bug 509), `Preferences-2026-12-19-134328.ips` (bug 509), `Preferences-2026-12-19-134548.ips`, `Preferences-2026-12-19-134705.ips` | 4 | All blocked on `CoreBluetooth:-[CBXpcConnection _sendBarrier]` (`semaphore_wait_trap`, `waitEvent = [2, 18446744005107584700]`). `Bridge-134340`'s 440-process stackshot confirms `bluetoothd`, `remoted`, `replicatord`, `intelligenceflowd`, and `geod` were all dead at `13:43:40` due to `os_channel_init_ring`. |
| `Preferences-2026-12-19-133038/133353/134059.ips` (bug 509) | 3 | Scene/exit watchdogs (`0x8BADF00D`); Track 4 owns Preferences. |
| `Photos-2026-12-19-134731.ips` | 1 | `FRONTBOARD/0x8BADF00D` blocked in `GeoServices` `_os_unfair_lock_lock_slow` (`_GEOConfigHasValue`) while `geod` crash-looped `11x` on Skywalk. |
| `WeatherPoster-2026-12-19-134454/134459/134459.000.ips` | 3 | `scene-create` watchdogs blocked in `XPCSession.sendSync` (`weatherd`/`geod` dead on Skywalk); Track 3 owns WeatherPoster. |
| `AegirPoster-2026-12-19-134444/134449.ips` | 2 | Distinct userland pointer corruptions (`0x0020005f81ee1728` in `CFPrefs` KVO `objc_msgSend`; `far=0x1d` in `IOGPUMetalSuballocatorAllocate+448` via `AGXMetalA12`). Track 3 `#10` also documents both; unresolved pending `MallocScribble` repro. |
| `Discord-2026-12-19-133753.ips` | 1 | `0x0100000006d0a1c9` in `swift_getObjCClassFromObject` (`-[UITraitCollection encodeWithCoder:]`); Track 1 owns Discord. |
| `ResetCounter-2026-12-19-132908.ips` | 1 | Bug `115`, `Boot faults: wdog,reset_in1`, `Reset count: 0`, `Boot failure count: 1`. |

---

## 3. P0 Root Cause Analysis — `locationd` `Cohort:0` & `EVFILT_WORKLOOP` Bit 9 (`0x200`)

### 3.1 Complete Crash Pattern Across All 25 `locationd` Crashes

| Signature | Count | Faulting Address / ESR | Matching Thread & `x25` Stack Offset |
| --- | --- | --- | --- |
| `_dispatch_set_priority_and_voucher_slow+252` | 17 | `SIGBUS` permission fault writing refcount of RO `CFString @"com.apple.locationd"` | `CLMotionStateSilo`: **`x25 = stack_top - 0x2020`** (`...fe0`) in 17/17 (`sp = top - 0x28a0` in 13x `kevent_id`; `sp = top - 0x1aa0` in 4x `pthread_dependency_wait_np`, where `x25` is `0x580` *below* current `sp`) |
| `_dispatch_lane_serial_drain+212` | 6 (incl. `133922`) | `SIGTRAP` (`esr = 0xf200c472`, PAC DA trap authenticating `dc->do_vtable`) | `IDSInternalQueue` (2x, `top - 0x2020`), `CLStepCountNotifierSilo` (2x, `top - 0x2020`, one in `__psynch_mutexwait`), `com.apple.cloudkit.notification-listener` (1x, `top - 0x2020`, `0x110` *below* `sp`), `CLClientManagerSilo` (`133922`, `top - 0x2a20`, in `objc_autoreleasePoolPop`) |
| `?+0xffffff8000000000 <- _dispatch_client_callout+16` | 2 (`112246.000`, `112253`) | `EXC_BAD_ACCESS` instruction abort at `0xffffff8000000000` | `CLClientManagerSilo`: **`x25 = stack_top - 0x2a20`** (`...5e0`, `sp + 0x1740`) |

All 25 crashes occur on `Cohort:0` reading a stale/reused stack-allocated `dispatch_sync_context_s` (`x25`) across **five distinct queues** (`CLMotionStateSilo`, `CLClientManagerSilo`, `IDSInternalQueue`, `CLStepCountNotifierSilo`, and `com.apple.cloudkit.notification-listener` — ruling out `LocationSupport`-only logic!). Every worker stack uses the exact `0x8c000` pthread stride, placing `x25` at `stack_top - 0x2020` (22/25) or `stack_top - 0x2a20` (3/25).

### 3.2 Proven `24B156` vs `22H390` `EVFILT_WORKLOOP` ABI Mismatch

Diffing `24B156` `libdispatch.dylib` against iOS 18.1 `libdispatch.dylib` revealed a **new** `kevent_id` path:
- `__dispatch_lane_push_waiter` (`24B156` `0x1af3d7e90..0x1af3d7ea8`, absent in iOS 18.1): when `dq_state & DLOCK_FAILED_TRYLOCK (0x2)`, `!DQF_MUTABLE`, and `!(dq_state & 0x30_00000000)`, saves `old_dq_state` (`[dsc+0x70]`) and `&dq->dq_state` (`[dsc+0x78]`).
- `__dispatch_event_loop_wait_for_ownership` (`24B156` `0x1af3f0110..0x1af3f015c`, absent in iOS 18.1): emits an `EVFILT_WORKLOOP` change kevent with **`fflags = 0x388`** (`0x200 | NOTE_WL_IGNORE_ESTALE | NOTE_WL_DISCOVER_OWNER | NOTE_WL_SYNC_WAKE`), `ext[0] = &dq->dq_state`, `ext[1] = 0x30_fffffffe`, `ext[2] = old_dq_state`.

Diffing all 7 `sysfilt_ops[16]` (`EVFILT_WORKLOOP = -17`) callbacks between `22H390` (`sysfilt_ops = 0xfffffff007a18220`, `wl_ops = 0xfffffff007a18198`) and `24B156` (`sysfilt_ops = 0xfffffff007c1ed28`, `wl_ops = 0xfffffff007c1ece0`) confirmed that **bit 9 (`0x200`) is the sole new `NOTE_WL_*` flag**:

| Callback | `22H390` (`kc22`) | `24B156` (`kc24`) | Effect of `fflags & 0x200` on unpatched `22H390` |
| --- | --- | --- | --- |
| `filt_wl_validate` | `0xfffffff0082fdf40` (checks only bit 7 with `EV_DELETE`) | `0xfffffff00a6ddae4` (checks bit 7 **and bit 9** with `EV_DELETE`) | Accepts invalid `EV_DELETE` with bit 9 |
| `filt_wlattach` (`THREAD_REQUEST = 1`) | `0xfffffff0082ffee4` (no bit-9 check) | `0xfffffff00a6dfb18` (`tbnz w9, #9, EINVAL`) | Accepts invalid bit 9 on `THREAD_REQUEST` |
| `filt_wlattach` (`SYNC_WAIT = 0x80000000`) | `0xfffffff0082fff98` (`mov w10, #0x90`) | `0xfffffff00a6dfba8` (`mov w10, #0x290`) | Accepts invalid bit 9 on `SYNC_WAIT` |
| `filt_wlattach` (`SYNC_WAKE \| DISCOVER_OWNER`) | `0xfffffff0082fff48` (no bit-9 check) | `0xfffffff00a6dfbd8..0xfffffff00a6dfc00` (rejects `(fflags & 0x280) == 0x200` and `(fflags & 0x200) && kn_qos != 0`) | Accepts malformed bit-9 attach |
| `filt_wlupdate` (`is_touch == 1`) | `0xfffffff0082fe224` (no bit-9 check; `and w8, w8, #0xfffffe0f` at `0xfffffff0082fe3d8`) | `0xfffffff00a6dde10..0xfffffff00a6dde24` (returns `-2` immediately when `w4 == 1 && (fflags & 0x200)`); clears `0xfffffc0f` (`0x3f0`) at `0xfffffff00a6ddfb4` | **Mutates existing waiter knote**, leaves bit 9 permanently stuck in `kn_sfflags`, updates `kqwl_owner`, and **fires `sync_wake`** (`0xfffffff0082fe420`) |
| `filt_wltouch` | `0xfffffff0082ffc60..0xfffffff0082ffc94` (always writes `kn_sfflags`/`kn_sdata`/`kn_ext`; does not map `-2 -> 0`) | `0xfffffff00a6df870..0xfffffff00a6df8a0` (`cmn w20, #2; b.eq return_0`) | Overwrites `kn_sfflags`/`kn_sdata`/`kn_ext` even if `filt_wlupdate` returned `-2` |

`filt_wlprocess` (`w4 == 2`), `filt_wlsync_wait`, `f_post_register_wait`, `f_allow_drop`, and `f_detach` showed no bit-9 differences.

### 3.3 Semantic Fix (`KernelHybridWorkloopFlagResolver.swift`)

Created:
- `Sources/Liter8Core/Resolvers/Kernel/KernelHybridWorkloopFlagResolver.swift`
- `Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridWorkloopFlagResolverTests.swift`

Key properties:
- **Zero hardcoded offsets:** Discovers `kevent_register` -> `sysfilt_ops[16]` -> `filt_wl_validate`, `filt_wltouch`, `filt_wlupdate`, and `filt_wlattach` semantically (supporting both `kc22` `add+ldr` and `kc24` scaled `ldr`).
- **Exact `24B156` semantics (34 records: 28-word cave + 6 inline edits):**
  1. `validateCave` (9 words): rejects `(fflags & 0x200) && (flags & EV_DELETE)` with `EINVAL`, preserving bit-7 check.
  2. `touchCave` (5 words): replaces `filt_wltouch`'s `bl filt_wlupdate` (verified to be the only `w4 == 1` caller; `filt_wlprocess` passes `w4 == 2`). If `kev->fflags & 0x200`, returns `0` immediately via `filt_wltouch`'s epilogue without modifying `kn_sfflags`/`kn_sdata`/`kn_ext` or firing `sync_wake`; otherwise tail-branches to `filt_wlupdate` preserving `lr`.
  3. `wlupdate-sfflags-mask` (1 word): `and w8, w8, #0xfffffe0f` -> `and w8, w8, #0xfffffc0f` (`0x1216_6508`).
  4. `attach-syncwait-mask` (1 word): `mov w10, #0x90` -> `mov w10, #0x290` (`0x5280_520a`).
  5. `attach1Cave` (4 words): rejects `0x200` on `THREAD_REQUEST (1)` (`EINVAL` via in-cave `b` trampoline so all conditional branches stay within range).
  6. `attach48Cave` (10 words): rejects `(fflags & 0x280) == 0x200`, preserves bit-5 check, rejects `(fflags & 0x200) && kn_qos != 0` (`EINVAL`).
- **Disjoint cave slot:** `headSlackWords = 1792`, `tailReserveWords = 1024` inside `com.apple.kernel.__TEXT_EXEC` (`0xe4a798..0xe4a804` on `22H390`), strictly disjoint from `Sysctl`@64, `IOMFB`@256, `HIDEvent`@512, `IOGPU`@1024, `PrivGrant`@1536 (ends `0xe4a578`), and tail-allocated `exec-handle-sugid` (`0xe4bed4..0xe4bffc`).
- **Idempotency & fail-closed guards:** Rejects missing/ambiguous anchors, unexpected `f_flags`/`f_peek`, corrupt pre-images, small caves, and mixed clean/patched states.

---

## 4. `usermanagerd` Persona Investigation (`22H390` vs `24B156`)

- `sys_persona` (syscall `494`, `narg = 6`, `ab = 24`) is ABI-compatible between `22H390` (`0xfffffff008373b10`) and `24B156` (`0xfffffff00a75c2d8`): same ops `0..9`, `0x158` (V1) / `0x15c` (V2) `kpersona_info` sizes, and `0x200` max IDs.
- `22H390` `persona_init_begin` (`0xfffffff008323ef8`: `sub w8, w2, #9; cmn w8, #9; b.hi ok`) **accepts persona types `1..8`**, confirming `PERSONA_SYSTEM` (`4`) and `PERSONA_SYSTEM_PROXY` (`6`) are supported by the `22H390` kernel.
- `24B156` `usermanagerd` imports `_voucher_get_current_persona` in addition to `22H390`'s persona imports; `usermanagerd` (`pid 113`, uptime `874.3s`) was alive with `0` crashes.
- `launchd`'s `kpersona_find_by_type() failed with ret -1 errno 3` and `installd`'s `UserManager returned an empty persona list` (`NSPOSIXErrorDomain:2`) are therefore **not** a kernel persona-type limit; they belong in Track 5 (`personaalloc` / `l8roothidehooks` / `usermanagerd` cleanup).

---

## 5. Required Minimal Wiring Snippets (Shared Files Not Edited)

### `Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift`
Append `KernelHybridWorkloopFlagResolver().resolve(in: image)` inside `KernelBootHybridSEPResolver.resolve(in:)`:
```diff
             + KernelHybridPrivGrantResolver().resolve(in: image)
+            + KernelHybridWorkloopFlagResolver().resolve(in: image)
```
*(Also register `"hybrid-workloop-flag": KernelHybridWorkloopFlagResolver.name` in `Sources/Liter8CLI/Support.swift` with matching `case KernelHybridWorkloopFlagResolver.name:` in `resolveRecords(named:in:options:)`, and add `hybrid-workloop-flag` to `componentDiscussion` in `Sources/Liter8CLI/PatchCommands.swift`, if standalone CLI resolution is desired. Update `Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift` expected `KernelBootHybridSEPResolver` count by `+34` alongside Tracks 2 (`+85`) and 4 (`+86`): `744 + 34 = 778` standalone, or `949` combined with IOSurface + BatteryPack; non-hybrid `boot-sep` stays `274`.)*

---

## 6. Test Results & Unverified Items

- `swift test -c release --scratch-path /tmp/liter8-build-track6 --filter KernelHybridWorkloopFlagResolverTests` -> **`EXIT=0`**, `3/3` tests passed in `6.489s` (`testFailsClosedOnMissingAmbiguousCorruptMixedAndSmallCave` `0.001s`, `testResolvesAndStaysDisjointOnReal22H390Kernelcache` `6.488s`, `testResolvesAppliesAndReResolvesIdempotentlyOnSyntheticKernel` `0.000s`).
  - Verified exact `34` unique records (`28`-word cave at `0xe4a798..0xe4a804`, `va = 0xfffffff007e4e798`, `headSlackWords = 1792`, `tailReserveWords = 1024`), zero byte overlap against all `744` existing `KernelBootHybridSEPResolver` records (and disjoint from Track 2 `IOSurface` at `2048` and Track 4 `BatteryPack` at `2304`), clean guarded combined apply, and identical idempotent re-resolve + re-apply.
  - Independently disassembled all `28` emitted cave words with `r2` at `0xfffffff007e4e798` and verified every branch target (`0xfffffff0082fdf54`, `0xfffffff0082ffd5c`, `0xfffffff0082fe224`, `0xfffffff0082ffee8`, `0xfffffff0082ffff0`, `0xfffffff0082fff4c`), register liveness, and ARM64 bit-9 encodings (`0x280`, `0x290`, `0x200`, `0xfffffc0f`).
- **Not run:** Full `make check` / `ReleaseFixtureTests` (pending coordinator wiring of shared files), non-hybrid `boot-sep` regression check post-wiring (resolver is not yet wired into any plan).
- **Unverified on hardware (needs boot test after coordinator wiring):**
  1. Rebuilt hybrid kernelcache (`778` records) booting with `locationd` running without `Cohort:0` `SIGTRAP`/`SIGBUS`/`0xffffff8000000000` crashes or `Heartbeat underflow` across 10+ minutes and repeated boot.
  2. Whether `locationd` has any secondary `Cohort:0` stack corruption trigger independent of `EVFILT_WORKLOOP` bit 9 (`0x200`) — discriminating test: log `locationd` CrashReporter count and `locationd` `kevent_id` activity on the `778`-record boot (and inspect `locationd.cpu_resource` if any spin recurs).
  3. Re-checking `Bridge`, `Preferences`, `Photos`, `WeatherPoster`, `bluetoothd`, `remoted`, `remotepairingdeviced`, `replicatord`, `intelligenceflowd`, `geod`, `WeatherWidget`, `kbd`, `featureaccessd`, and `mobileassetd` once Track 1 resolves `os_channel_init_ring` (`+228` and `+264`).
  4. Live SSH (`root@127.0.0.1:2222`, `alpine`) returned `Permission denied` on a single attempt after the initial session, so post-`13:57` live logs were not pulled.
