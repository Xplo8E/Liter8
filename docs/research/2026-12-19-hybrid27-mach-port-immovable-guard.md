# Track 2 Investigation & Design: Hybrid iOS 27 `OS_REASON_GUARD` (`namespace: 23, code: 0x2000_0020_0000_XXXX`)

- **Date:** 2026-12-19
- **Scope:** Booting iOS 27.2.1 (`24B156`) userland on the iOS 18.7.12 (`22H390`) A12 (`iPhone11,6` / `d331pap`) kernel via `boot-hybrid-sep`
- **Status:** Root cause verified from live boot logs (`launchd.log`), raw `22H390` kernelcache, extracted `24B156` kernelcache (`kc24.bin`), `24B156` `libxpc.dylib` (shared cache), and `24B156` `libsystem_kernel.dylib`; semantic resolver specified; **no source code files modified** in this research phase

---

## 1. Executive Summary

During the live hybrid boot (`24B156` userland on `22H390` kernel), `launchd.log` recorded **1,068 process terminations** across **38 distinct system and user daemons** (`runningboardd`, `accountsd`, `SpringBoard`, `remoted`, `configd`, `driverkitd`, `powerd`, `securityd`, `tccd`, `mobilegestalt.xpc`, etc.) with:

> `exited with exit reason (namespace: 23 code: 0x200000200000XXXX) - OS_REASON_GUARD`

Decoding the 64-bit guard reason (`GUARD_TYPE_MACH_PORT = 1 << 61 = 0x2000_0000_0000_0000`, `kGUARD_EXC_IMMOVABLE = 0x20 << 32`, low 32 bits = local Mach port name `0x0c03..0x8103`) and tracing both `24B156` userland and `22H390` vs `24B156` XNU reveals an exact Mach port lifecycle mismatch:

1. In `24B156`, `libxpc.dylib` derives client/connection Mach ports (`0x1805b6c74 -> 0x1805b6828`) via `mach_port_construct` with `options.flags = 0x283f` (`MPO_PROVISIONAL_ID_PROT_OPTOUT | MPO_CONNECTION_PORT | MPO_STRICT | MPO_INSERT_SEND_RIGHT | MPO_IMPORTANCE_RECEIVER | MPO_TEMPOWNER | MPO_QLIMIT | MPO_CONTEXT_AS_GUARD`), **deliberately omitting `MPO_IMMOVABLE_RECEIVE` (`0x80`)**, and also constructs connection ports with `0x28ab` (`0x1805b67d8`), `0x08b3` (`0x1805e3064`, extracting `MAKE_SEND_ONCE` at `0x1805e3240`), and `0x08a3` (`0x1805d6cf8`).
2. In `24B156` (`xnu-13432`, `kc24.bin`), `mach_port_construct` (`fo=0x31e99d0`) maps `MPO_CONNECTION_PORT` (`0x800`) to `kobject_desc[5]` (`"connection port"`, `flags = 0x1f4`, which does not force immovable status) and only sets `immovable_receive` (`[port, #1] = 2`) when `MPO_IMMOVABLE_RECEIVE` (`0x80`) is requested (`0x31e9c50`). For `0x283f`, `[port, #1] & 7 == 0`, so send and receive rights are movable (`0x31de98c`, `0x31dcd88`). Even when `0x80` is passed (`0x28ab`, `0x08b3`), send immovability in `24B156` is gated per-right on `entry->ie_bits & IE_BITS_IMMOVABLE_SEND` (`0x800000`), not globally on `port->ip_flags`.
3. In `22H390` (`xnu-11417`), once `Sandbox.kext` registers the `ipc_service_port_label` callback table (`0x2f81fc8 -> bl #0xe7fc18` writing `0x9cc130`), `mach_port_construct` (`0xe82380 -> 0xe79a10`) attaches a non-NULL `splabel` (`x21`) to `MPO_CONNECTION_PORT` (`0x800`), skips the `MPO_SERVICE_PORT` guard (`0xe82280`), and **unconditionally executes `0xe82284: orr w12, w11, #0x60000` (`ip_immovable_receive | ip_immovable_send`)** regardless of `-service_port_defense_enabled` (`0x9cc128 == 0`) and regardless of whether `MPO_IMMOVABLE_RECEIVE` (`0x80`) was passed. An exhaustive scan of `22H390` confirms `0xe82284` is the **only** site in `22H390` that ever sets `ip_immovable_send` (`0x40000`) on non-kobject user ports, while `ipc_right_copyout` (`0xe78a90`) unconditionally stamps `ip_immovable_receive` (`0x20000`) on `!MPO_SERVICE_PORT` labeled receive rights during copyout.
4. When `24B156` daemons transfer or copy those `MPO_CONNECTION_PORT` rights (`MOVE_SEND` `0x11`, `MOVE_SEND_ONCE` `0x12`, `COPY_SEND` `0x13`), `22H390` `ipc_right_copyin_check_guard` (`0xe77cf4 -> 0xe77e3c`) and `ipc_right_copyin` (`0xe78458` / `0xe784d8` / `0xe7867c -> 0xe78780`) fail the IPC transfer (`MACH_SEND_INVALID_DEST` / `KERN_INVALID_CAPABILITY`) and call `mach_port_guard_exception_immovable` (`0x161c97c`), terminating the process in `mach_port_guard_ast` (`0xe6e398`).

**Recommended Fix (Option 1):** Add a dedicated `KernelHybridMachPortGuardResolver` (`Sources/Liter8Core/Resolvers/Kernel/KernelHybridMachPortGuardResolver.swift`), strictly scoped to `KernelBootHybridSEPResolver` (`boot-hybrid-sep`, zero effect on `boot` or `boot-sep`), emitting two 4-byte in-place patches:
- `kernel.hybrid-mach-port-guard.connection-port-construct` (`fo=0xe82284` on `22H390`): `orr w12, w11, #0x60000` (`0x320F_056C`) -> `mov w12, w11` (`0x2A0B_03EC`), stopping `mach_port_construct` from forcibly setting `0x60000` on `MPO_CONNECTION_PORT` (`!MPO_SERVICE_PORT`).
- `kernel.hybrid-mach-port-guard.connection-port-copyout` (`fo=0xe78a90` on `22H390`): `orr w8, w8, #0x20000` (`0x320F_0108`) -> `nop` (`0xD503_201F`), stopping `ipc_right_copyout` from forcibly setting `ip_immovable_receive` (`0x20000`) on `!MPO_SERVICE_PORT` labeled receive rights.

---

## 2. Live Boot Evidence (`launchd.log`)

Direct analysis of `launchd.log` (`54,353` lines) in `h27_logs/log/com.apple.xpc.launchd/launchd.log` establishes:

- Total `namespace:` exit lines: **2,047**, partitioning cleanly into:
  - **`1,068` exits** with `(namespace: 23 code: 0x200000200000XXXX) - OS_REASON_GUARD` (`GUARD_TYPE_MACH_PORT` + `kGUARD_EXC_IMMOVABLE` `0x20`).
  - **`979` exits** with `(namespace: 9 code: 0x8) - OS_REASON_EXEC` (Track 1 Seatbelt/containermanagerd upcall, analyzed separately).
- **0** other `namespace: 23` guard codes appear anywhere in the boot log (`0` occurrences of `0x10`, `0x100`, `0x200`, `0x40`, etc.).
- Every single one of the **1,068** `namespace: 23` codes has upper 32 bits equal to `0x20000020` and a valid low-numbered Mach port name (`(port & 3) == 3`, table indices `12..129`, `0` anomalies).
- The **38 affected services** (`37` `user/501/*` + `1` `system/com.apple.iomfb_bics_daemon`) break down into:
  - `runningboardd` (`306` kills, rapid immediate respawn loop across ports `0x0f03..0x2903`, lifetime `110..4067 ms`) and `accountsd` (`101` kills, `60..4095 ms`).
  - Core system/service daemons respawned ~33-36 times across the 5-minute capture window (`UserEventAgent-System`, `configd`, `remoted`, `CoreAuthentication.daemon`, `PowerUIAgent`, `biomed`, `contextstored`, `driverkitd`, `itunescloudd`, `mediaremoted`, `powerd`, `powerexperienced`, `uarpd`, `PerfPowerServices`, `WirelessRadioManager`, `aonsensed`, `powerexceptionsd`, `cloudd`).
  - `SpringBoard` (`11` kills, `ran for 22982..30185 ms`, ports `0x0e03..0x1b13`, dying ~30 seconds after each launch/respring) and `tccd` (`7` kills, `49..4924 ms`).
  - `16` single-kill daemons (`1` kill logged before capture ended or launch throttling held), including `securityd` (`0x5a0f`, `7659 ms`), `mobilegestalt.xpc` (`0x8103`, `1205 ms`), and `iomfb_bics_daemon` (`0x6c03`, `1295 ms`).

### 2.1 Complete Inventory of the 38 `namespace: 23` Killed Services

| # | Kills | `launchd` Target | Observed Mach Port Names (`code & 0xffffffff`) | `ran for` Range |
| --- | --- | --- | --- | --- |
| 1 | `306` | `user/501/com.apple.runningboardd` | `0x0f03`, `0x1003`, `0x1103`, `0x1203`, `0x1303`, `0x1403`, ... (16 distinct) | `110..4067 ms` |
| 2 | `101` | `user/501/com.apple.accountsd` | `0x0d03`, `0x0f03`, `0x1003`, `0x1103`, `0x1203`, `0x1303`, ... (12 distinct) | `60..4095 ms` |
| 3 | `36` | `user/501/com.apple.UserEventAgent-System` | `0x2203`, `0x2303`, `0x2403`, `0x2503`, `0x2603`, `0x2703`, ... (9 distinct) | `59..5231 ms` |
| 4 | `36` | `user/501/com.apple.configd` | `0x0c07`, `0x3513`, `0x360f`, `0x3613`, `0x4103`, `0x4203`, ... (18 distinct) | `59..3709 ms` |
| 5 | `36` | `user/501/com.apple.remoted` | `0x0e03`, `0x0f03`, `0x1003`, `0x1103`, `0x1203`, `0x1303`, ... (12 distinct) | `70..3475 ms` |
| 6 | `35` | `user/501/com.apple.CoreAuthentication.daemon` | `0x1003`, `0x1203`, `0x1303`, `0x1403`, `0x1503`, `0x1603`, ... (12 distinct) | `65..396 ms` |
| 7 | `35` | `user/501/com.apple.PowerUIAgent` | `0x0c03`, `0x0f03`, `0x1003`, `0x1103`, `0x1203`, `0x1303`, ... (11 distinct) | `54..317 ms` |
| 8 | `35` | `user/501/com.apple.biomed` | `0x2103`, `0x2303`, `0x2403`, `0x2503`, `0x2603`, `0x2703`, ... (9 distinct) | `142..4069 ms` |
| 9 | `35` | `user/501/com.apple.contextstored` | `0x0e03`, `0x0f03`, `0x1103`, `0x1203`, `0x1303`, `0x1403`, ... (10 distinct) | `108..2842 ms` |
| 10 | `35` | `user/501/com.apple.driverkitd` | `0x2103`, `0x2203`, `0x2303`, `0x2803`, `0x2903` | `96..2187 ms` |
| 11 | `35` | `user/501/com.apple.itunescloudd` | `0x0e03`, `0x1003`, `0x1103`, `0x1203`, `0x1303`, `0x1403`, ... (11 distinct) | `54..161 ms` |
| 12 | `35` | `user/501/com.apple.mediaremoted` | `0x0f03`, `0x1003`, `0x1103`, `0x1203`, `0x1303`, `0x1403`, ... (10 distinct) | `153..5051 ms` |
| 13 | `35` | `user/501/com.apple.powerd` | `0x2d07`, `0x2e07`, `0x2f07`, `0x3007`, `0x3107`, `0x3207`, ... (14 distinct) | `3070..10608 ms` |
| 14 | `35` | `user/501/com.apple.powerexperienced` | `0x1003`, `0x1103`, `0x1203`, `0x1303`, `0x1403`, `0x1603`, ... (10 distinct) | `108..395 ms` |
| 15 | `35` | `user/501/com.apple.uarpd` | `0x0e03`, `0x1603`, `0x2103`, `0x2203`, `0x2803`, `0x2903` | `188..4148 ms` |
| 16 | `34` | `user/501/com.apple.PerfPowerServices` | `0x0e03`, `0x0f03`, `0x1003`, `0x1203`, `0x1303`, `0x1403`, ... (11 distinct) | `232..1882 ms` |
| 17 | `34` | `user/501/com.apple.WirelessRadioManager` | `0x0f07`, `0x1003`, `0x1007`, `0x1107`, `0x1203`, `0x1207`, ... (17 distinct) | `456..3518 ms` |
| 18 | `34` | `user/501/com.apple.aonsensed` | `0x1103`, `0x1203`, `0x1303`, `0x1403`, `0x1503`, `0x1603`, ... (10 distinct) | `413..2689 ms` |
| 19 | `34` | `user/501/com.apple.powerexceptionsd` | `0x2303`, `0x2803`, `0x2b03`, `0x3f03` | `139..2846 ms` |
| 20 | `33` | `user/501/com.apple.cloudd` | `0x0e13`, `0x0f13`, `0x1013`, `0x1113`, `0x1213`, `0x1313`, ... (11 distinct) | `58..894 ms` |
| 21 | `11` | `user/501/com.apple.SpringBoard` | `0x0e03`, `0x1107`, `0x1207`, `0x1303`, `0x1307`, `0x1403`, ... (11 distinct) | `22982..30185 ms` |
| 22 | `7` | `user/501/com.apple.tccd` | `0x1503`, `0x2303`, `0x2403`, `0x2603`, `0x2703`, `0x2a03` | `49..4924 ms` |
| 23 | `1` | `system/com.apple.iomfb_bics_daemon` | `0x6c03` | `1295..1295 ms` |
| 24 | `1` | `user/501/com.apple.DumpPanic` | `0x191b` | `3586..3586 ms` |
| 25 | `1` | `user/501/com.apple.OTACrashCopier` | `0x1903` | `2007..2007 ms` |
| 26 | `1` | `user/501/com.apple.accessibility.axassetsd` | `0x0f03` | `4451..4451 ms` |
| 27 | `1` | `user/501/com.apple.accessoryupdaterd` | `0x1703` | `3737..3737 ms` |
| 28 | `1` | `user/501/com.apple.batterytrapd` | `0x1103` | `2451..2451 ms` |
| 29 | `1` | `user/501/com.apple.centaurid` | `0x1703` | `4020..4020 ms` |
| 30 | `1` | `user/501/com.apple.healthd` | `0x1503` | `3690..3690 ms` |
| 31 | `1` | `user/501/com.apple.mobilegestalt.xpc` | `0x8103` | `1205..1205 ms` |
| 32 | `1` | `user/501/com.apple.nanoprefsyncd.2` | `0x1403` | `2426..2426 ms` |
| 33 | `1` | `user/501/com.apple.ospredictiond` | `0x1003` | `489..489 ms` |
| 34 | `1` | `user/501/com.apple.peakpowermanagerd` | `0x1603` | `1810..1810 ms` |
| 35 | `1` | `user/501/com.apple.routined` | `0x2203` | `4413..4413 ms` |
| 36 | `1` | `user/501/com.apple.securityd` | `0x5a0f` | `7659..7659 ms` |
| 37 | `1` | `user/501/com.apple.seserviced` | `0x2a03` | `513..513 ms` |
| 38 | `1` | `user/501/com.apple.wcd` | `0x1403` | `3078..3078 ms` |

Sample raw log entries:
- `2026-12-19 02:42:43.588747 (user/501/com.apple.runningboardd [35]) <Notice>: exited with exit reason (namespace: 23 code: 0x2000002000000f03) - OS_REASON_GUARD, ran for 4067ms`
- `2026-12-19 02:43:23.947679 (user/501/com.apple.SpringBoard [218]) <Notice>: exited with exit reason (namespace: 23 code: 0x2000002000001607) - OS_REASON_GUARD, ran for 22982ms`
- `2026-12-19 02:46:23.502994 (user/501/com.apple.remoted [1360]) <Notice>: exited with exit reason (namespace: 23 code: 0x2000002000001203) - OS_REASON_GUARD, ran for 73ms`

---

## 3. `22H390` XNU Mach Port Guard & Immovable Enforcement Map

### 3.1 `mach_port_guard_ast` (`fo=0xe6e35c..0xe6e53c`)

Disassembly of `kernelcache.release.iPhone11,2_4_6` at `fo=0xe6e35c` (`mach_port_guard_ast(thread, mach_exception_data_type_t code, mach_exception_data_type_t subcode)`):

```asm
0x0e6e390 (d360f035): ubfx  x21, x1, #0x20, #0x1d        ; guard flavor = (code >> 32) & 0x1fffffff
0x0e6e394 (94028131): bl    #0xf0e858                    ; get_threadtask(thread)
0x0e6e398 (710202bf): cmp   w21, #0x80                   ; fatal threshold: flavor <= 0x80 vs > 0x80
0x0e6e39c (54000328): b.hi  #0xe6e400                    ; non-fatal / soft-guard AST path (> 0x80)
0x0e6e3a0 (d0ffdd88): adrp  x8, #0xa20000
0x0e6e3a4 (f942b108): ldr   x8, [x8, #0x560]             ; telemetry / override pointer (0x0 -> 0xe6e430)
0x0e6e3a8 (b4000448): cbz   x8, #0xe6e430
...
0x0e6e430 (52800035): mov   w21, #1                      ; fatal guard
0x0e6e434 (94027e26): bl    #0xf0dccc                    ; current_proc()
0x0e6e454 (9412aff8): bl    #0x131a434                   ; exit_with_guard_reason(proc, ...)
```

When `flavor == 0x20` (`kGUARD_EXC_IMMOVABLE`), `cmp w21, #0x80` falls straight through to `exit_with_guard_reason` (`OS_REASON_GUARD`, `namespace: 23`). When `flavor > 0x80` (for example `0x400000`, `kGUARD_EXC_IMMOVABLE | soft`), `0xe6e39c` branches to `0xe6e400`, which checks `task` guard-exception flags at `[task + 0x5fc]` (`bits 4, 5, 6, 7`) and normally returns cleanly without killing the task.

### 3.2 All Producers of `kGUARD_EXC_IMMOVABLE` (`0x20`) in `22H390`

Scanning the entire `22H390` binary (`__PRELINK_TEXT` `0x8000..0x98c000` and `__TEXT_EXEC` `0xe40000..0x3194000`) locates:

- `mach_port_guard_exception` (`fo=0x161c8f8..0x161c978`, `41` callers total): packs `(1 << 61) | ((flavor & 0x1fffffff) << 32) | port_name` into `x1`, sets `w3 = 1` (`fatal`) if `flavor < 0x81`, and tail-branches (`0x161c978: b #0xee8a8c`) to `thread_guard_violation` (`0xee8a8c`). Only **1** of its 41 callers passes `w2 = 0x20`.
- `mach_port_guard_exception_immovable` (`fo=0x161c97c..0x161ca48`, `2` callers total): verifies `space == [task + 0x318]` (`0x161c9d0`), calls `0xed6558` (`proc` `[proc + 0x84]` reader) only when `(port->io_bits & 0x3ff)` is `1` (`IKOT_THREAD_CONTROL`) or `2` (`IKOT_TASK_CONTROL`) where `([proc + 0x84] & 8) == 0` downgrades `w2` to soft `0x400000`, and otherwise sets `w2 = 0x20` (`0x161ca20`) and tail-branches to `mach_port_guard_exception` (`0x161c8f8`).

Thus, **every single `kGUARD_EXC_IMMOVABLE` (`0x20`) guard exception in `22H390`** originates from **only three sites**:

1. **Site 1 (`ipc_right_copyin_check_guard`, `fo=0xe77c7c..0xe77ea0`, called solely from `ipc_kmsg_copyin_header` at `0xe667a8`):**
   - For message header dispositions `0x11` (`MOVE_SEND`), `0x12` (`MOVE_SEND_ONCE`), and `0x13` (`COPY_SEND`) when `entry->ie_bits & 0x50000` and the port is active (`0xe77ca0..0xe77cf4`):
     ```asm
     0x0e77cec (91002209): add   x9, x16, #8
     0x0e77cf0 (39400929): ldrb  w9, [x9, #2]          ; byte +2 of port->ip_flags ([port, #10])
     0x0e77cf4 (37100a29): tbnz  w9, #2, #0xe77e38     ; bit 18 = 0x40000 (ip_immovable_send)
     ...
     0x0e77e38 (aa1003e2): mov   x2, x16
     0x0e77e3c (941e92d0): bl    #0x161c97c            ; mach_port_guard_exception_immovable
     0x0e77e40 (17ffffee): b     #0xe77df8             ; returns w0 = 0 (FALSE)
     ```
   - `ipc_right_copyin_check_guard` **does not check `ALLOW_IMMOVABLE_SEND`**. Returning `0` causes `ipc_kmsg_copyin_header` (`0xe667ac: cbz w0, #0xe670d8`) to abort `mach_msg` immediately.

2. **Site 2 (`ipc_right_copyin`, `fo=0xe77fa4..0xe78860`, called at `0xe66920`, `0xe66984`, `0xe66adc`, and `ipc_object_copyin` `0xe6cd90`):**
   - On `COPY_SEND` (`0x13`, `0xe78454..0xe78458`), `MOVE_SEND_ONCE` (`0x12`, `0xe784d4..0xe784d8`), and `MOVE_SEND` (`0x11`, `0xe78678..0xe7867c`):
     ```asm
     0x0e78454 (37000057): tbnz  w23, #0, #0xe7845c    ; skip if ALLOW_IMMOVABLE_SEND (bit 0)
     0x0e78458 (379018a8): tbnz  w8, #0x12, #0xe7876c  ; port->ip_flags & 0x40000 (ip_immovable_send)
     ```
   - On jump to `0xe7876c..0xe78784`, it unlocks the port, calls `mach_port_guard_exception_immovable` (`0x161c97c`), and returns `w0 = 0x14` (`KERN_INVALID_CAPABILITY`).

3. **Site 3 (`ipc_right_copyin`, `MOVE_RECEIVE` `0x10`, `fo=0xe78240..0xe78300 -> 0xe785f4..0xe78608 -> 0xe78748`):**
   - Checks `(io_bits & 0x3ff) != 0` (`kobject`), `io_bits & 0x400`, `port->ip_flags & 0x20000` (`ip_immovable_receive` at `0xe782f0`), `(ip_flags >> 29) == 1` (`0xe782fc`), or `ip_flags & 0x1000` (`0xe78300`). Unlocks the port, calls `mach_port_guard_exception(name, 0, 0x20)` (`0x161c8f8`), and returns `0x14` (`KERN_INVALID_CAPABILITY`).

### 3.3 Exhaustive Survey of `ip_immovable_send` (`0x40000`) & `ip_immovable_receive` (`0x20000`) Setters in `22H390`

Scanning `22H390`'s IPC subsystem (`0xe50000..0xec0000`) finds **every** instruction setting bit 18 (`0x40000`) or bit 17 (`0x20000`) in `port->ip_flags`:

- **`ip_immovable_send` (`0x40000`) has only TWO setters in the entire kernel:**
  1. `mach_port_construct` (`fo=0xe82284`): `orr w12, w11, #0x60000` for `!MPO_SERVICE_PORT` (`0x400000 == 0`) ports with non-NULL `splabel` (i.e., **`MPO_CONNECTION_PORT` `0x800`**).
  2. `ipc_port_alloc_special` (`fo=0xe94c0c`): sets `0x40000` when bit 3 (`0x8`, `IP_ALLOC_IMMOVABLE_SEND`) is passed. Checking **all** callers of `0xe94ac4` across `22H390` confirms only kernel/task/thread control kobject allocators (`0xe98a58` `w1=1`, `0xe98b90` `w1=1`, `0xe9a090` `w22=0x2e/0x2f`, `0xe9ab5c` thread kobject) pass bit 3 (`0x8`); special reply port allocation (`0xe94dfc..0xe94e0c`) passes `orr w2, w3, #3` (no `0x8`).
  *(Note: `0xe6e31c` constructs bitmask `0xeffff`, not a port flag.)*

- **`ip_immovable_receive` (`0x20000`) setters in `22H390`:**
  1. `mach_port_construct` (`fo=0xe82284`): `orr w12, w11, #0x60000` on `MPO_CONNECTION_PORT` (`0x800`).
  2. `mach_port_construct` (`fo=0xe82270`): `orr w14, w13, #0x20000` on `MPO_SERVICE_PORT` when `-service_port_defense_enabled` (`0x9cc128`) is `1` (it is `0` in `22H390`).
  3. `ipc_right_copyout` (`fo=0xe78a90`): `orr w8, w8, #0x20000` when copying out a receive right (`MOVE_RECEIVE`, `IKOT_NONE`) with `!(io_bits & 0x400)`, `!(ip_flags & 0x400000)` (`!MPO_SERVICE_PORT`), and `ip_splabel != NULL`. (Separate branch `0xe78ab0` only fires when `service_port_defense_enabled == 1` and `MPO_SERVICE_PORT == 1`.)
  4. `mach_port_guard_locked` (`fo=0xe8249c`) and `mach_port_guard_with_flags` (`fo=0xe827b8`): set `0x20000` only when the caller explicitly passes `MPO_IMMOVABLE_RECEIVE` (`0x80` -> `w3 & 2`) / `MPG_IMMOVABLE_RECEIVE`.
  5. `ipc_port_alloc_init` (`fo=0xe6f52c`, `0xe6f580`): sets `0x20020000` on `MPO_REPLY_PORT` (`0x1000`) for platform/hardened procs (`0xed276c`), and `0xa0020000` on `MPO_CONNECTION_PORT_WITH_PORT_ARRAY` (`0x8000`).
  6. Special kernel/host ports (`0xe92704`, `0xea0268`, `0xea112c`).

---

## 4. Exact Root Cause: `24B156` Userland vs `22H390` vs `24B156` XNU

### 4.1 What `24B156` `libxpc.dylib` & `libsystem_kernel.dylib` Construct

Inspecting `24B156` `libxpc.dylib` (`0x18059a000..0x1805fb4b0` in `dyld_shared_cache_arm64e.01`) and `libsystem_kernel.dylib` (`0x23cbc4000`):

- **`0x1805b6828` (`_xpc_connection_derive_port` / connection port helper):** Sets `options.flags = w1 | 0x800` (`MPO_CONNECTION_PORT`), `options.mpl.mpl_qlimit = 6`, `[sp, #0x40] = service_port_or_sentinel` (`[options + 8]`), and calls `_mach_port_construct` via `0x1805d1c48` (`0x188138df0` -> `libsystem_kernel`_`mach_port_construct` at `0x23cbc8460`). Note `0x1805d1c94` panics with `brk #1` (`0x1805d1d24`) if `mach_port_construct` returns `3` or `6`, and `0x1805b6a58` executes `brk #1` on unexpected Mach errors.
- **`0x1805b6c74` (called by `0x1805b6a5c` at `0x1805b6a8c` and `0x1805b6bbc` to populate `[conn, #0x4c]`):** Calls `0x1805b6828` with `w1 = 0x203f`, producing **`options.flags = 0x283f`**:
  - `0x0001` (`MPO_CONTEXT_AS_GUARD`)
  - `0x0002` (`MPO_QLIMIT`)
  - `0x0004` (`MPO_TEMPOWNER`)
  - `0x0008` (`MPO_IMPORTANCE_RECEIVER`)
  - `0x0010` (`MPO_INSERT_SEND_RIGHT`)
  - `0x0020` (`MPO_STRICT`)
  - `0x0800` (`MPO_CONNECTION_PORT`)
  - `0x2000` (`MPO_PROVISIONAL_ID_PROT_OPTOUT`)
  - **`0x0080` (`MPO_IMMOVABLE_RECEIVE`) is deliberately OMITTED.**
- **`0x1805b67b4` (populates `[conn, #0x44]`):** Passes `w1 = 0x20ab` (`options.flags = 0x28ab`: includes `0x80` `MPO_IMMOVABLE_RECEIVE`, omits `0x10` `MPO_INSERT_SEND_RIGHT`); `0x1805b6ac8` later inserts `MAKE_SEND` (`0x14`) on `[conn, #0x44]` into `[conn, #0x4c]` when `[conn, #0x108]` bit 3 is set.
- **`0x1805e3064`:** Uses `options.flags = 0x08b3` (`MPO_CONNECTION_PORT | MPO_IMMOVABLE_RECEIVE | MPO_STRICT | MPO_INSERT_SEND_RIGHT | MPO_QLIMIT | MPO_CONTEXT_AS_GUARD`) and extracts `MACH_MSG_TYPE_MAKE_SEND_ONCE` (`0x15`) via `_mach_port_extract_right` (`0x1805e3240`).
- **`0x1805d6cf8`:** Uses `options.flags = 0x08a3`.
- **`0x18059b32c` (`0x203b`) and `0x1805ace94` (`0x1033` `MPO_REPLY_PORT`):** Do not set `MPO_CONNECTION_PORT`.

`24B156` daemons actively pass and copy these derived `MPO_CONNECTION_PORT` send/send-once rights (`[conn, #0x4c]` / `[conn, #0x48]`) via `mach_msg` (`MOVE_SEND` `0x11`, `MOVE_SEND_ONCE` `0x12`, `COPY_SEND` `0x13`) during XPC connection bringup and handshakes (`0x1805b5ff4..0x1805b6000`, `0x1805b607c`, `0x1805b7138..0x1805b727c`).

### 4.2 Why `24B156` (`xnu-13432`) Permits This While `22H390` (`xnu-11417`) Kills All 38 Daemons

| Behavior | `24B156` (`xnu-13432`, `kc24.bin`) | `22H390` (`xnu-11417`) |
| --- | --- | --- |
| `MPO_CONNECTION_PORT` (`0x800`) descriptor / flags | Maps `0x800` -> `kobject_desc[5]` (`"connection port"`, `flags = 0x1f4`, `& 0xc == 4` != 0 -> does **not** force immovable). Strips `0x2000` (`0x31e9a58`) before object switch. | `0xe79a10` (`MPO_CONNECTION_PORT` splabel lookup) activates once `Sandbox.kext` registers `0x9cc130` (`0x2f81fc8 -> 0xe7fc18`). Returning non-NULL `splabel` causes `0xe82284` to force `ip_flags \|= 0x60000` (`ip_immovable_receive \| ip_immovable_send`) whenever `!MPO_SERVICE_PORT`. |
| `0x283f` (no `0x80` `MPO_IMMOVABLE_RECEIVE`) | `0x31e9c50`: `tbz w24, #7` leaves `[port, #1] & 7 == 0` (movable). Both `ipc_right_copyin_check_guard` (`0x31de98c`) and `sub_31dcd4c` (`0x31dcd88`) skip immovable checks when `[port, #1] & 7 == 0`. | `0xe82284` ignores the absence of `0x80` and unconditionally stamps `0x60000` (`ip_immovable_receive \| ip_immovable_send`) onto `[port, #8]`. |
| `0x28ab` / `0x8b3` / `0x8a3` (with `0x80`) | `[port, #1] = 2` (`immovable_receive`), while send-right checks at `0x31de994` / `0x31df344` / `0x31df390` / `0x31df3b4` test per-entry `entry->ie_bits & IE_BITS_IMMOVABLE_SEND` (`0x800000`). | `0xe82284` forcibly stamps `0x40000` (`ip_immovable_send`) globally on `port->ip_flags`, blocking all `MOVE_SEND`/`MOVE_SEND_ONCE`/`COPY_SEND` transfers on that port in every space. |
| `ipc_right_copyout` (`MOVE_RECEIVE`) | `0x31df95c..0x31df998` checks `kobject_desc` flags rather than forcing immovable on non-service splabel ports. | `0xe78a48..0xe78a94` unconditionally stamps `0x20000` (`ip_immovable_receive`) whenever `!(io_bits & 0x400)`, `!(ip_flags & 0x400000)`, and `ip_splabel != NULL`. |

**End-to-end failure chain on live hybrid boot:**
1. `Sandbox.kext` initializes `0x9cc130` (`0x2f81fc8 -> 0xe7fc18`).
2. Every `24B156` daemon using XPC creates `0x283f` / `0x28ab` / `0x08b3` connection ports via `mach_port_construct`.
3. `22H390` `mach_port_construct` (`0xe82284`) forces `port->ip_flags |= 0x60000` (`ip_immovable_receive | ip_immovable_send`).
4. When the daemon sends or copies the port's right (`0x11` / `0x12` / `0x13`) in `mach_msg` (`ipc_kmsg_copyin_header -> ipc_right_copyin_check_guard` at `0xe77cf4 -> 0xe77e3c`) or `ipc_object_copyin -> ipc_right_copyin` (`0xe78458` / `0xe784d8` / `0xe7867c -> 0xe78780`), `22H390` aborts the IPC call and triggers `mach_port_guard_exception_immovable` (`0x161c97c`, flavor `0x20`), killing the daemon at AST return (`0xe6e398`) with `namespace: 23 code: 0x200000200000XXXX`.

*(Other Mach IPC paths checked and confirmed benign or aligned: `KernelHybridMachMsgResolver` already verifies `mach_msg2_trap` `MACH64_USER_OPTION_MASK` `0x0000_001f_0fb7_dbbf`; `MPO_REPLY_PORT` `0x1000` and `MPO_CONNECTION_PORT_WITH_PORT_ARRAY` `0x8000` only set `ip_immovable_receive` `0x20000` on `22H390` without setting `0x40000`, matching `24B156` `kobject_desc[10]` `0x0040` and `[6]` `0x0260`.)*

---

## 5. Design Options Evaluated

### Option 1 (Recommended): Root-Cause Port Construction & Copyout Alignment (`mach_port_construct` + `ipc_right_copyout`)

- **Changes (2 in-place 4-byte patches, zero code caves):**
  1. In `mach_port_construct` (`fo=0xe82284`), replace `orr w12, w11, #0x60000` (`0x320F_056C`) with `mov w12, w11` (`0x2A0B_03EC`).
  2. In `ipc_right_copyout` (`fo=0xe78a90`), replace `orr w8, w8, #0x20000` (`0x320F_0108`) in the `!MPO_SERVICE_PORT && ip_splabel != NULL` path with `nop` (`0xD503_201F`).
- **Behavior after fix:**
  - `MPO_CONNECTION_PORT` (`0x800`) without `0x80` (`0x283f`): neither `ip_immovable_receive` (`0x20000`) nor `ip_immovable_send` (`0x40000`) is stamped at construction or receive-copyout. `MOVE_SEND`, `MOVE_SEND_ONCE`, `COPY_SEND`, and `MOVE_RECEIVE` all succeed with `KERN_SUCCESS` (`0`).
  - `MPO_CONNECTION_PORT` with `0x80` (`0x28ab`, `0x08b3`, `0x08a3`): `mach_port_guard_locked` (`0xe824a0`) still enforces `ip_immovable_receive` (`0x20000`), matching `24B156`, while spurious `ip_immovable_send` (`0x40000`) is no longer forced, allowing send/send-once right transfers.
  - `MPO_SERVICE_PORT` (`0x400`), `MPO_REPLY_PORT` (`0x1000`), `MPO_CONNECTION_PORT_WITH_PORT_ARRAY` (`0x8000`), and task/thread control ports (`0xe94c0c`): completely unchanged.
- **Assessment:** Cleanest, minimal, addresses the exact ABI divergence at creation/copyout time so Mach IPC transfers succeed cleanly rather than failing at copyin. Residual risk is limited to the unverified hardware hypothesis that no `24B156` daemon attempts `MOVE_RECEIVE` on an `MPO_IMMOVABLE_RECEIVE` (`0x80`) or reply port, or sends a task/thread-control right without `ALLOW_IMMOVABLE_SEND` (both of which `24B156` itself also guards).

### Option 2: Suppress / Downgrade `kGUARD_EXC_IMMOVABLE` (`0x20`) in `mach_port_guard_ast` (`fo=0xe6e398`)

- **Mechanism:** Intercept `w21 == 0x20` before `cmp w21, #0x80` (`0xe6e398`) and branch to the soft-guard path (`0xe6e400`) or clean return (`0xe6e458`).
- **Why Rejected:**
  1. **Too late in the syscall path:** `ipc_right_copyin_check_guard` (`0xe77e40`) has already aborted `mach_msg` (`MACH_SEND_INVALID_DEST`), and `ipc_right_copyin` (`0xe7874c`) has already returned `KERN_INVALID_CAPABILITY` (`0x14`). `24B156 libxpc.dylib` aborts (`brk #1` at `0x1805b6d70`, `0x1805b6a14`) or invalidates connections (`0x1805b6070`) on Mach errors, turning `OS_REASON_GUARD` kills into `SIGTRAP` traps or stalled IPC.
  2. **Over-broad:** Suppresses genuine `kGUARD_EXC_IMMOVABLE` violations on task/thread-control kobject ports (`0xe94c0c`).

### Option 3: Bypass `ip_immovable_send` (`0x40000`) at Copyin Enforcement (`ipc_right_copyin_check_guard` + `ipc_right_copyin`)

- **Mechanism:** Patch `0xe77cf4` (`ipc_right_copyin_check_guard`) plus `0xe78458`, `0xe784d8`, `0xe7867c` (`ipc_right_copyin`), either unconditionally (4 NOPs) or via a code-cave shim checking `(io_bits & 0x3ff) == 0` (`IKOT_NONE`).
- **Why Secondary to Option 1:**
  - Four patch sites (plus trampoline cave if preserving `IKOT_TASK_CONTROL`/`IKOT_THREAD_CONTROL` guards) versus Option 1's two 4-byte in-place instructions.
  - Does not clear `ip_immovable_receive` (`0x20000`) on `0x283f` connection ports (`MOVE_RECEIVE` at `0xe782f0` would still fire unless `0xe82284` and `0xe78a90` are also fixed).
  - Could still be added later if hardware testing ever shows a non-kobject `ip_immovable_send` edge case, though exhaustive scan of `22H390` shows `0xe82284` is the sole non-kobject `0x40000` setter.

---

## 6. Recommended Semantic Resolver Specification

### 6.1 File Placement & Scoping

- Add `Sources/Liter8Core/Resolvers/Kernel/KernelHybridMachPortGuardResolver.swift` (`public static let name = "kernel-hybrid-mach-port-guard"`), leaving [KernelHybridMachMsgResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridMachMsgResolver.swift) focused on `mach_msg2_trap` user-option sanitization and validation.
- Wire `KernelHybridMachPortGuardResolver().resolve(in: image)` exclusively inside `KernelBootHybridSEPResolver.resolve(in:)` ([KernelPlanResolvers.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift#L160-L180)), which already enforces `seenOffsets` non-overlap checks.
- **Zero impact on `boot` / `boot-sep`:** `KernelBootResolver` and `KernelBootWithSEPResolver` never invoke `KernelHybridMachPortGuardResolver`.

### 6.2 Semantic Anchor Discovery (Zero Hardcoded Offsets)

Both patches scan `layout.executableFileRanges` (`4`-byte aligned) using parameterized ARM64 bitmask matching (no fixed offsets, no register hardcoding, accepting both unpatched original bytes and already-patched replacement bytes for idempotency, failing closed via `PatchfinderError.missingAnchor` / `PatchfinderError.ambiguousAnchor` when `count != 1`).

#### Patch 1: `kernel.hybrid-mach-port-guard.connection-port-construct` (`mach_port_construct`)

Matches the unique 9-instruction `service_port_defense_enabled` / `MPO_SERVICE_PORT` vs `MPO_CONNECTION_PORT` guard block (`22H390` `fo=0xe82270..0xe82290`, target at `+0x14 = 0xe82284`):

| Offset | Decoded `22H390` Instruction | Fixed Bits / Parameterized Mask | Role |
| --- | --- | --- | --- |
| `+0x00` | `orr w14, w13, #0x20000` (`0x320f01ae`) | `(w0 & 0xffff_fc00) == 0x320f_0000` -> `regTmp = Rd`, `regOrig = Rn` | Candidate `ip_flags \|= ip_immovable_receive` |
| `+0x04` | `ands w12, w12, w11, lsr #22` (`0x6a4b598c`) | `(w1 & 0xffe0_fc00) == 0x6a40_5800` && `Rn == Rd` -> `regFlag = Rd`, `regVal = Rm` | Checks `service_port_defense_enabled & (flags >> 22)` |
| `+0x08` | `csel w11, w14, w13, ne` (`0x1a8d11cb`) | `w2 == (0x1a80_1000 \| (regOrig << 16) \| (regTmp << 5) \| regVal)` | Selects `w14` if service defense enabled |
| `+0x0c` | `tbnz w12, #0, +0x8` (`0x3700004c`) | `w3 == (0x3700_0040 \| regFlag)` | Branch to store/override |
| `+0x10` | `tbnz w11, #0x16, +0x14` (`0x37b000ab`) | `w4 == (0x37b0_00a0 \| regVal)` | Skip forcing `0x60000` only if `MPO_SERVICE_PORT` (`bit 22`) set |
| `+0x14` | **Target (`0xe82284`):** `orr w12, w11, #0x60000` (`0x320f056c`) or patched `mov w12, w11` (`0x2a0b03ec`) | `orig = 0x320f_0400 \| (regVal << 5) \| regScratch`; `repl = 0x2a00_03e0 \| (regVal << 16) \| regScratch`; require `regScratch != regVal` | **Patched instruction:** forces `ip_immovable_receive \| ip_immovable_send` (`0x60000`) |
| `+0x18` | `tst w11, #0x400000` (`0x720a017f`) | `w6 == (0x720a_001f \| (regVal << 5))` | Tests `MPO_SERVICE_PORT` (`bit 22`) |
| `+0x1c` | `csel w11, w12, w11, eq` (`0x1a8b018b`) | `(w7 & 0xffff_fc1f) == (0x1a80_0000 \| (regVal << 16) \| regVal)` -> `regScratch = Rn` | Selects forced `0x60000` when `!MPO_SERVICE_PORT` |
| `+0x20` | `str w11, [x10, #8]` (`0xb900094b`) | `(w8 & 0xffff_fc1f) == (0xb900_0800 \| regVal)` | Writes `port->ip_flags` |

- **Original word at `0xe82284`:** `0x320F_056C` (`6c 05 0f 32` LE, `orr w12, w11, #0x60000`).
- **Replacement word at `0xe82284`:** `0x2A0B_03EC` (`ec 03 0b 2a` LE, `orr w12, wzr, w11` = `mov w12, w11`).

#### Patch 2: `kernel.hybrid-mach-port-guard.connection-port-copyout` (`ipc_right_copyout`)

Matches the unique `ip_splabel` immovable-receive copyout block (`22H390` `fo=0xe78a48..0xe78ab4`, target at `0xe78a90`):

| Offset | Decoded `22H390` Instruction | Fixed Bits / Parameterized Mask | Role |
| --- | --- | --- | --- |
| `+0x00` | `ldr w8, [x20]` (`0xb9400288`) | `(w0 & 0xffff_fc00) == 0xb940_0000` -> `regTmp0 = Rd`, `regPort = Rn` | Loads `port->io_bits` |
| `+0x04` | `and w9, w8, #0x400` (`0x12160109`) | `(w1 & 0xffff_fc00) == 0x1216_0000 && Rn == regTmp0` -> `regTmp1 = Rd` | Tests kobject / inline bit `0x400` |
| `+0x08` | `ldr w8, [x20, #8]` (`0xb9400a88`) | `(w2 & 0xffff_ffe0) == (0xb940_0800 \| (regPort << 5))` -> `regFlags = Rd` | Loads `port->ip_flags` |
| `+0x0c` | `and w10, w8, #0x400000` (`0x120a010a`) | `(w3 & 0xffff_ffe0) == (0x120a_0000 \| (regFlags << 5))` -> `regTmp2 = Rd` | Tests `MPO_SERVICE_PORT` (`bit 22`) |
| `+0x10` | `orr w9, w9, w10` (`0x2a0a0129`) | `w4 == (0x2a00_0000 \| (regTmp2 << 16) \| (regTmp1 << 5) \| regTmp1)` | Combines `0x400` and `0x400000` |
| `+0x14` | `cbnz w9, #0xe78a9c` (`0x35000209`) | `(w5 & 0xff00_001f) == (0x3500_0000 \| regTmp1)` -> `skipOffset` | Skips to `MPO_SERVICE_PORT` branch |
| `+0x18` | `ldr x16, [x20, #0x88]` (`0xf9404690`) | `(w6 & 0xffff_ffe0) == (0xf940_4400 \| (regPort << 5))` -> `regPtr = Rd` | Loads PAC'd `port->ip_splabel` |
| `skipOffset` | `tbz w8, #0x16, done` (`0x36b007e8`) | `(ws0 & 0xfff8_001f) == (0x36b0_0000 \| regFlags)` | Verifies sibling `MPO_SERVICE_PORT` block |
| `target - 4` | `cbz x16, done` (`0xb4000870`) | `(wtPrev & 0xff00_001f) == (0xb400_0000 \| regPtr)` | Post-`autda` NULL check |
| `target` (`+0x48`) | **Target (`0xe78a90`):** `orr w8, w8, #0x20000` (`0x320f0108`) or `nop` (`0xd503201f`) | `orig = 0x320f_0000 \| (regFlags << 5) \| regFlags`; `repl = 0xd503_201f` | **Patched instruction:** forces `ip_immovable_receive` |
| `target + 4` | `str w8, [x20, #8]` (`0xb9000a88`) | `wtNext == (0xb900_0800 \| (regPort << 5) \| regFlags)` | Writes `port->ip_flags` |
| `target + 8` | `b done` (`0x14000040`) | `(wtBranch & 0xfc00_0000) == 0x1400_0000` | Branches to `MOVE_RECEIVE` copyout exit |

- **Original word at `0xe78a90`:** `0x320F_0108` (`08 01 0f 32` LE, `orr w8, w8, #0x20000`).
- **Replacement word at `0xe78a90`:** `0xD503_201F` (`1f 20 03 d5` LE, `nop`).

### 6.3 Verification Against Live Binaries & Invariants

Tested offline against raw `22H390` (`kernelcache.release.iPhone11,2_4_6`) and `24B156` (`kc24.bin`):
- **Unique match on `22H390`:** Patch 1 matches `1` time (`0xe82284`), Patch 2 matches `1` time (`0xe78a90`) across all `35,995,648` bytes of `__TEXT_EXEC` (`0xe40000..0x3194000`).
- **Fail-closed on `24B156`:** Both matchers return `0` candidates on `kc24.bin` (`0x1158000..0x3a54000`).
- **Idempotency:** Applying both replacements in memory and re-running both matchers yields identical `(offset, original, replacement)` tuples (`0xe82284`, `0xe78a90`).
- **Non-overlap:** Verified against `work-d331pap-hybrid27/patch-records/boot-kernel.json`; `0` overlapping offsets (`0xe82284` and `0xe78a90` are untouched by any existing patch).
- **BTI, PAC, register, and stack safety:**
  - Neither patch touches function prologues (`pacibsp`), branch targets/landing pads, stack layout, or callee-saved registers.
  - PAC discriminator check: `ipc_port_alloc_special` (`0xe94bb8..0xe94bdc`) mixes `(port->ip_flags >> 3) & 0xc000` (bits `[18:17]`, `0x60000`) with `kotype ^ 0xd25a` when signing `ip_kobject` (`[port, #0x48]`). However, both `mach_port_construct` (`0xe82284`) and `ipc_right_copyout` (`0xe78a90`) only execute for `IKOT_NONE` (`io_bits & 0x3ff == 0`) user ports where `ip_kobject` is unused, while `ip_splabel` (`[port, #0x88]`) is signed with fixed salt `0x306e` (`0xe82258`, `0xe78a70`) independent of `port->ip_flags`.

---

## 7. Unit, Fixture, and Hardware Verification Plan

1. **Synthetic Unit Tests (mirroring [KernelHybridM2ResolversTests.swift](file:///Users/tretrauit/Documents/code/Liter8/Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridM2ResolversTests.swift)):**
   - **Clean resolution & idempotency:** Build a synthetic Mach-O `__TEXT_EXEC` image containing both parameterized blocks (with non-`22H390` register encodings as well as `22H390` registers), verify `resolve(in:)` returns the two exact `PatchRecord` entries, apply via `GuardedPatchApplier`, re-resolve on patched bytes (must equal original records), and re-apply (`alreadyApplied`).
   - **Fail-closed negative cases:**
     - Missing `mach_port_construct` block -> throws `PatchfinderError.missingAnchor`.
     - Missing `ipc_right_copyout` block -> throws `PatchfinderError.missingAnchor`.
     - Duplicate `mach_port_construct` or duplicate `ipc_right_copyout` block -> throws `PatchfinderError.ambiguousAnchor`.
     - Unexpected `0x220a017f` / wrong `csel` / missing sibling `tbz` -> fails closed.
     - Pre-image mismatch in `GuardedPatchApplier` -> aborts all-or-nothing without partial mutation.
   - **Plan isolation & non-overlap:**
     - Verify `KernelBootResolver` and `KernelBootWithSEPResolver` emit **0** `kernel.hybrid-mach-port-guard.*` records.
     - Verify `KernelBootHybridSEPResolver` includes both records with zero overlapping offsets.
2. **Private `22H390` Release Fixture Test:**
   - Run `LITER8_FIXTURE_ROOT=... swift test` / `make test-fixtures` against `22H390` `kernelcache.release.iPhone11,2_4_6` (and check `boot` / `boot-sep` fixture hashes remain unchanged).
3. **Discriminating Hardware Validation (`boot-hybrid-sep`):**
   - After rebuilding `boot-kernel` with `KernelHybridMachPortGuardResolver`, boot `iPhone11,6` (`d331pap`) and capture `launchd.log` and `h27-spawn.log`:
     - Verify `namespace: 23 code: 0x20000020*` exits drop from `1,068` (`38` daemons) to **`0`**.
     - Watch specifically for any `SIGTRAP` / `brk #1` (`namespace: 2` / `code: 5` or `OS_REASON_SIGNAL`) or `"Failed to derive connection port"` in `libxpc` clients/daemons (`runningboardd`, `remoted`, `SpringBoard`, `securityd`, `tccd`), which would indicate either a missed IPC error return or an additional `0x80` / reply-port `MOVE_RECEIVE` mismatch.
