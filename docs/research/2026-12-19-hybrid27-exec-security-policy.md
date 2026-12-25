# Track 1 Investigation & Design: Hybrid iOS 27 `OS_REASON_EXEC` (`9 / 0x8` Security Policy) & `_process_matches_constraint`

- **Date:** 2026-12-19
- **Scope:** Booting iOS 27.2.1 (`24B156`) userland on the iOS 18.7.12 (`22H390`) A12 (`iPhone11,6` / `d331pap`) kernel via `boot-hybrid-sep`
- **Status:** Root cause verified from live boot logs + raw `22H390` and extracted `24B156` kernelcaches; semantic fix specified; **no source files modified** in this research phase

---

## 1. Executive Summary

During the live hybrid boot (`24B156` userland on `22H390` kernel), `launchd.log` recorded **979 process terminations** across **31 distinct system and user daemons** (`backboardd`, `cfprefsd`, `locationd`, `CommCenter`, `bluetoothd`, `lockdownd`, `osanalyticshelper`, `analyticsd`, `sharingd`, `apsd`, etc.) with:

> `exited with exit reason (namespace: 9 code: 0x8) - OS_REASON_EXEC` (`EXEC_EXIT_REASON_SECURITY_POLICY`)

Every single failure traces back to **one ABI/architecture mismatch between `22H390` `Sandbox.kext` and `24B156` userspace**, not to missing built-in profiles, compiled bytecode drift, or AMFI code-signing rejections:

1. In iOS 18 (`22H390`), `Sandbox.kext`'s `mpo_cred_label_update_execve` hook checks container entitlements (`application-groups`, `system-container`, `system-groups`, `system-group-containers`, or `container-required` without a supplied path) for binaries carrying a named Seatbelt profile, and calls `container_upcall` (`0x2fa1600`) -> `container_manager_get_process_containers` (`0x2f9faa8`), which looks up **`HOST_CONTAINERD_PORT` (`25` / `0x19`)** via `host_get_special_port`.
2. In iOS 27 (`24B156`), Apple **removed** the kernel-to-`containermanagerd` Mach upcall (`HOST_CONTAINERD_PORT`, `CM_KERN_REQUEST_*`, `"failed to upcall to containermanagerd..."`, and `"container list get:"` are completely absent from extracted `24B156` kernelcache `kc24.bin`), and `24B156` `launchd` / `containermanagerd` never register `HOST_CONTAINERD_PORT`.
3. On `22H390`, `host_get_special_port(..., -1, 25, ...)` fails (`0x4a`), `container_upcall` returns `0x4a`, `mpo_cred_label_update_execve` logs `"failed to upcall to containermanagerd for a platform app"` and returns `1` (`EPERM`) to `exec_mach_imgact`, and `exec_activate_image` kills the process with `os_reason_create(9, 8)`.

**Recommended fix (Option 2):** Extend [KernelHybridSandboxResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridSandboxResolver.swift) (scoped exclusively to `boot-hybrid-sep`) with a third semantic 1-instruction patch (`kernel.hybrid-sandbox.skip-container-upcall`) that locates the unique `ADRP+ADD` reference to `"failed to upcall to containermanagerd for a platform app"`, verifies the surrounding `bl container_upcall` / `cbz w0, <continue>` / `b <error_exit>` / argument-setup semantics, and rewrites the preceding `bl container_upcall` (`0x2f91ec8`: `94003dce`) to `mov w0, #0` (`52800000`).

**Secondary Track (`_process_matches_constraint`, 6x on console):** Disassembly of `AMFI` `mac_syscall` op `0x66` (`0x2191e08`) shows `_process_matches_constraint` is an informational LWCR query `IOLog` print when `0x218be40` returns an error string in its `0x404`-byte output buffer. It does **not** kill processes at `execve` (zero AMFI exec failures in `launchd.log` or `h27-spawn.log`). However, because `h27_logs/` does not include the kernel serial console log, the exact six `%s` reason strings and whether any `24B156` daemon later denies an XPC request from a failed LWCR query remain **unverified** until serial log capture after Track 1 is fixed.

---

## 2. Live Boot Evidence (`launchd.log`, `h27-spawn.log`, and `24B156` Entitlements)

### 2.1 `launchd.log` & `h27-spawn.log` Breakdown

Direct inspection of `launchd.log` (`54,353` lines) in `h27_logs/log/com.apple.xpc.launchd/launchd.log` shows:

- **979 exits** with `(namespace: 9 code: 0x8) - OS_REASON_EXEC`, paired 1-to-1 with **979 lines** of `<Notice>: xpcproxy exited due to OS_REASON_EXEC`.
- **31 unique killed service labels** (`116` locationd + `70` cameracaptured + `16 x 36` + `6 x 35` + `7 x 1` = `979`).
- **0 AMFI `OS_REASON_EXEC` kills** and **0 `containermanagerd` exits** (`24` log lines for `com.apple.containermanagerd`, `0` exits; both `containermanagerd` PID `83` and `containermanagerd.system` PID `123` survived).
- All remaining exit reasons in `launchd.log` (`1,068` exits) are Mach port guard exceptions (`namespace: 23 code: 0x20000020... - OS_REASON_GUARD`) and 4 normal/other exits (`securityresearchdeviceinit`, `bcmwlan-0x1000006c3`, `SpringBoard` sent by `l8boot[120]`, `mtmergeprops`).
- `h27-spawn.log` shows `posix_spawn` of `xpcproxy` succeeding (`rc=0`) for killed daemons both early in boot before tweak injection activates (`inj=0`, e.g. `backboardd` PID `72`, `locationd` PID `79`, `lockdown` PID `92`, `cfprefsd` PID `122`) and after tweak injection activates (`inj=1`). This confirms the failure is purely inside `xpcproxy`'s `execve` transition in kernel, unrelated to userland dylib injection.
- `launchd.log` also records `20` occurrences of `denied lookup: name = com.apple.cfprefsd.daemon, requestor = (dead-on-arrival)[0], error = 159: Sandbox restriction`; this is a downstream consequence of `com.apple.cfprefsd.xpc.daemon` and `com.apple.cfprefsd.xpc.daemon.system` being killed 36 times each by `9/0x8`.

### 2.2 Complete Inventory of the 31 Killed `24B156` Daemons

Cross-referencing all 31 killed labels against the decrypted `24B156` root filesystem (`141-09290-223.dmg`) and `22H390` `Sandbox.kext` confirms an **exact 100% correlation**: **31/31 killed daemons** carry **both** a Seatbelt sandbox profile entitlement (`seatbelt-profiles`, `com.apple.private.sandbox.profile`, or `com.apple.private.sandbox.profile:embedded`) **and** at least one container entitlement (`com.apple.security.application-groups`, `com.apple.security.system-container`, `com.apple.security.system-groups`, or `com.apple.security.system-group-containers`), and **0** of those profile names are missing from `22H390` `Sandbox.kext`.

| `9/0x8` Exits | `launchd` Target | Binary | Sandbox Profile | Container Entitlements (`ckeys`) |
| --- | --- | --- | --- | --- |
| `116` | `user/501/com.apple.locationd` | `/usr/libexec/locationd` | `['locationd']` | `system-container`, `system-groups` |
| `70` | `user/501/com.apple.cameracaptured` | `/usr/libexec/cameracaptured` | `temporary-sandbox` | `system-groups` |
| `36` | `user/501/com.apple.CommCenter` | `.../CommCenter` | `['CommCenter']` | `application-groups`, `system-container`, `system-groups` |
| `36` | `user/501/com.apple.atc` | `/usr/libexec/atc` | `['AirTraffic']` | `application-groups`, `system-groups` |
| `36` | `user/501/com.apple.backboardd` | `/usr/libexec/backboardd` | `['backboardd']` | `application-groups`, `system-container` |
| `36` | `user/501/com.apple.bluetoothd` | `/usr/sbin/bluetoothd` | `['BTServer']` | `system-groups` |
| `36` | `user/501/com.apple.cfprefsd.xpc.daemon` | `/usr/sbin/cfprefsd` | `['cfprefsd']` | `system-groups` |
| `36` | `system/com.apple.cfprefsd.xpc.daemon.system` | `/usr/sbin/cfprefsd` | `['cfprefsd']` | `system-groups` |
| `36` | `user/501/com.apple.dasd` | `/usr/libexec/dasd` | `['temporary-sandbox']` | `system-groups` |
| `36` | `user/501/com.apple.dt.remotepairingdeviced` | `/usr/libexec/remotepairingdeviced` | `temporary-sandbox` | `system-groups` |
| `36` | `user/501/com.apple.identityservicesd` | `.../identityservicesd` | `['identityservicesd']` | `system-groups` |
| `36` | `user/501/com.apple.imagent` | `.../imagent` | `['imagent']` | `application-groups`, `system-groups` |
| `36` | `user/501/com.apple.nfcd` | `/usr/libexec/nfcd` | `nfcd` | `system-groups` |
| `36` | `system/com.apple.osanalytics.osanalyticshelper` | `.../osanalyticshelper` | `temporary-sandbox` | `system-groups` |
| `36` | `user/501/com.apple.parsecd` | `.../parsecd` | `['parsecd']` | `application-groups`, `system-group-containers` |
| `36` | `user/501/com.apple.rapportd` | `/usr/libexec/rapportd` | `['rapportd']` | `application-groups` |
| `36` | `user/501/com.apple.seld` | `/usr/libexec/seld` | `seld` | `system-groups` |
| `36` | `user/501/com.apple.sharingd` | `/usr/libexec/sharingd` | `['sharingd']` | `application-groups`, `system-groups` |
| `35` | `user/501/com.apple.ManagedSettingsAgent` | `.../ManagedSettingsAgent` | `['temporary-sandbox']` | `system-groups` |
| `35` | `system/com.apple.analyticsd` | `.../analyticsd` | `['analyticsd']` | `system-groups` |
| `35` | `user/501/com.apple.appprotectiond` | `/usr/libexec/appprotectiond` | `temporary-sandbox` | `system-container` |
| `35` | `user/501/com.apple.apsd` | `.../apsd` | `['apsd']` | `system-container`, `system-groups` |
| `35` | `user/501/com.apple.cloudpaird` | `/usr/libexec/audioaccessoryd` | `['temporary-sandbox']` | `system-groups` |
| `35` | `user/501/com.apple.passd` | `.../passd` | `['passd']` | `application-groups`, `system-groups` |
| `1` | `user/501/com.apple.amsaccountsd` | `.../amsaccountsd` | `temporary-sandbox` | `application-groups`, `system-group-containers` |
| `1` | `user/501/com.apple.assistantd` | `.../assistantd` | `['temporary-sandbox']` | `application-groups`, `system-group-containers` |
| `1` | `user/501/com.apple.mobile.lockdown` | `/usr/libexec/lockdownd` | `['lockdownd']` | `system-group-containers` |
| `1` | `user/501/com.apple.mobiletimerd` | `.../mobiletimerd` | `['temporary-sandbox']` | `application-groups`, `system-groups` |
| `1` | `user/501/com.apple.navd` | `.../navd` | `['navd']` | `application-groups` |
| `1` | `user/501/com.apple.peopled` | `.../peopled` | `temporary-sandbox` | `application-groups` |
| `1` | `user/501/com.apple.remindd` | `.../remindd` | `['temporary-sandbox']` | `application-groups` |

Conversely, surviving sandboxed daemons (`containermanagerd`, `containermanagerd.system`, `logd`, `runningboardd`, `routined`, `mediaremoted`, `remoted`, `driverkitd`, `securityd`, `CoreAuthentication.daemon`, `cloudd`) all have `ckeys=[]`, and surviving daemons with `ckeys != []` (`SpringBoard`, `wifid`, `accountsd`, `fairplayd.H2`, `timed`, `powerd`, `ReportCrash`) all have `prof=None` (unsandboxed, taking `[sp, #0x60] < 2` at `0x2f91e14`).

---

## 3. Kernel Disassembly & Root-Cause Analysis (`22H390` vs `24B156`)

All `22H390` file offsets below are measured in `/Users/tretrauit/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6` (`__TEXT_EXEC`: `vm = 0xfffffff007e44000`, `fo = 0xe40000..0x3194000`, slide `0xfffffff007004000`).

### 3.1 XNU `execve` Error Path (`OS_REASON_EXEC 9 / 0x8`)

1. `mac_cred_label_update_execve` (`0x15fe530`) zeroes `*mac_return` and iterates `mpc_ops[18]`.
2. In `22H390`, `Sandbox.kext`'s `mpc_ops` table starts at `0xe196e8` (`"Sandbox"` at `0x910dff`, `"Seatbelt sandbox policy"` at `0x910b04`). Slot `18` (`0xe19778`) holds `0x8010ec7902f910f8` (PAC discriminator `0xec79`, target `0x2f910f8`), and is the sole active `mpo_cred_label_update_execve` hook.
3. `exec_mach_imgact` (`0x130ce88..0x130cea4`) calls `mac_cred_label_update_execve` and stores `*mac_return` into `imgp->ip_mac_return` (`str w8, [x20, #0x2dc]`).
4. `exec_activate_image` (`0x1312864..0x1312874`) checks `[x20, #0x2dc]`:

```asm
0x1312864: b942de88  ldr w8, [x20, #0x2dc]       ; ip_mac_return
0x1312868: 34000248  cbz w8, 0x13128b0
0x131286c: 52800120  mov w0, #0x9                ; OS_REASON_EXEC
0x1312870: 52800101  mov w1, #0x8                ; EXEC_EXIT_REASON_SECURITY_POLICY
0x1312874: 9402d5b5  bl  0x13c7f48               ; os_reason_create(9, 8)
```

### 3.2 Trace of `Sandbox.kext` `mpo_cred_label_update_execve` (`0x2f910f8`)

1. **Profile & Identity Discovery (`0x2f910f8..0x2f915d0`):**
   - Calls `amfi_copy_seatbelt_profile_names` (`0x2f91178 -> 0x2190028`) to copy `"seatbelt-profiles"` (`w19 = count`, `[sp, #0x50] = names[]`), checks untrusted-spawn policy (`0x2f913c0`: `"only launchd is allowed to spawn untrusted binaries"`), records UID (`[sp, #0x9c]`) and `ustate` (`[sp, #0xa8]`), resolves the code-signing identifier string via `0x2f988f4(cred)` into `[sp, #0xc0]`, and checks `"com.apple.private.sandbox.profile"` (`0x2f9134c`) / `":embedded"` (`0x2f91428`) plus any `posix_spawnattr` overrides (`0x2f92024..0x2f92048` storing `container_path` into `[sp, #0x70]`).
   - Resolves `"com.apple.private.security.container-required"` via `0x2fa09bc` (`0x2f919f8`), setting `[sp, #0x98] = 1` when required (`[sp, #0x60]` holds `0` for unsandboxed, `1` for inline/compiled profile, or `const char *` built-in profile name `>= 2`).
2. **Container Upcall Gate (`0x2f91e10..0x2f91ef0`):**

```asm
0x2f91e10: f94033e8  ldr  x8, [sp, #0x60]        ; ctx.profile (0=none, 1=inline, >=2=builtin name)
0x2f91e14: f100091f  cmp  x8, #0x2
0x2f91e18: 54000322  b.hs 0x2f91e7c              ; named profile -> check container entitlements
0x2f91e1c: 394263e8  ldrb w8, [sp, #0x98]        ; ctx.container_required
0x2f91e20: 7100051f  cmp  w8, #0x1
0x2f91e24: 540001a1  b.ne 0x2f91e58              ; -> sandbox_apply
0x2f91e28: f9403be8  ldr  x8, [sp, #0x70]        ; ctx.container_path
0x2f91e2c: b5000168  cbnz x8, 0x2f91e58          ; already present -> sandbox_apply
...                                              ; 0x2f91e30..0x2f91e54: non-fatal type-1 log:
                                                 ; "%s expects container but none provided by containermanagerd"
0x2f91e58: 910183e0  add  x0, sp, #0x60          ; &ctx
0x2f91e5c: 910163e3  add  x3, sp, #0x58          ; &err_str
0x2f91e60: aa1603e1  mov  x1, x22                ; cred
0x2f91e64: aa1503e2  mov  x2, x21                ; vp / attr
0x2f91e68: 97fff069  bl   0x2f8e00c              ; sandbox_apply(&ctx, cred, vp, &err_str)
0x2f91e6c: aa0003f4  mov  x20, x0
0x2f91e70: 34ffe020  cbz  w0, 0x2f91a74          ; w20==0 -> cleanup & return 0
...
0x2f91e7c: 910183e1  add  x1, sp, #0x60          ; &ctx
0x2f91e80: aa1603e0  mov  x0, x22                ; cred
0x2f91e84: 94003bd8  bl   0x2fa0de4              ; check_container_entitlements(cred, &ctx)
0x2f91e88: 394263e8  ldrb w8, [sp, #0x98]
0x2f91e8c: 7100051f  cmp  w8, #0x1
0x2f91e90: 54000061  b.ne 0x2f91e9c
0x2f91e94: f9403be8  ldr  x8, [sp, #0x70]
0x2f91e98: b4000108  cbz  x8, 0x2f91eb8          ; container_required && !container_path -> upcall
0x2f91e9c: 3942c3e8  ldrb w8, [sp, #0xb0]        ; ctx.need_app_groups_upcall
0x2f91ea0: 370000c8  tbnz w8, #0x0, 0x2f91eb8
0x2f91ea4: 3942c7e8  ldrb w8, [sp, #0xb1]        ; ctx.need_system_container_upcall
0x2f91ea8: 37000088  tbnz w8, #0x0, 0x2f91eb8
0x2f91eac: 3942cbe8  ldrb w8, [sp, #0xb2]        ; ctx.need_system_groups_upcall
0x2f91eb0: 7100051f  cmp  w8, #0x1
0x2f91eb4: 54fffb41  b.ne 0x2f91e1c              ; no upcall needed -> sandbox_apply path
0x2f91eb8: f94063e8  ldr  x8, [sp, #0xc0]        ; cs_identity
0x2f91ebc: b4000148  cbz  x8, 0x2f91ee4          ; "attempting to use a container without a code signing identity."
0x2f91ec0: 910183e1  add  x1, sp, #0x60          ; &ctx
0x2f91ec4: aa1603e0  mov  x0, x22                ; cred
0x2f91ec8: 94003dce  bl   0x2fa1600              ; container_upcall(cred, &ctx)
0x2f91ecc: 34fffa80  cbz  w0, 0x2f91e1c          ; success -> 0x2f91e1c -> sandbox_apply
0x2f91ed0: b0fecc08  adrp x8, page_fo=0x912000
0x2f91ed4: 91399508  add  x8, x8, #0xe65         ; "failed to upcall to containermanagerd for a platform app"
0x2f91ed8: 17fffed2  b    0x2f91a20              ; log "Sandbox: hook..execve() killing ..." & mov w20, #1
...
0x2f91ee4: b0fecc08  adrp x8, page_fo=0x912000
0x2f91ee8: 91389908  add  x8, x8, #0xe26         ; "attempting to use a container without a code signing identity."
0x2f91eec: 17fffecd  b    0x2f91a20
```

3. **What `check_container_entitlements` (`0x2fa0de4`) and `container_upcall` (`0x2fa1600`) do:**
   - `0x2fa0de4` (sole caller `0x2f91e84`) inspects `application-groups` (`0x916c2d`), `system-container` (`0x916fcf`), `system-groups` (`0x916ff3`), and `system-group-containers` (`0x917014`). If `container_required == 1` and `container_path == NULL`, it populates `[sp, #0x70]` via `0x2f92db8` using `ustate` (`[sp, #0xa8]`). For container IDs not satisfied by glob helpers (`0x2f92ecc`), callbacks (`0x2fa1054`, `0x2fa0fe4`) set `[sp, #0xb0]` / `[sp, #0xb1]` / `[sp, #0xb2]` = `1`.
   - `0x2fa1600` (sole caller `0x2f91ec8`; **0** pointer-table entries in `__DATA*`; no `BTI C` pad) builds a Mach request packet (`0x2f9f5b4`), serializes the 4 container entitlements, and calls `0x2f9faa8` (`container_manager_get_process_containers`) at `0x2fa17d0`.
   - `0x2f9faa8` calls `host_get_special_port(..., -1, 0x19 /* HOST_CONTAINERD_PORT */, &port)` at `0x2f9faf0 -> 0xe92300`. When that fails, it logs `"Failed to get the HOST_CONTAINERD_PORT port: %d"` (`0x2f9fb10`) and returns `w19 = 0x4a`. `0x2fa1600` frees the packet and returns `0x4a`.
   - Caller #2 of `0x2f9faa8` is `0x2f7f9d8` inside the `mpc_syscall` handler (`0x2f7eacc`, `"container list get: %s, %s, %llu"`). When `0x2f9faa8` returns nonzero (`cbz w23, 0x2f804e4`), `0x2f7f9e8 -> b 0x2f7f754` cleans up and returns the error to userspace without killing the process.
   - Downstream inside `sandbox_apply` (`0x2f8e00c`): built-in profile lookup/unpack (`0x2f9ab64`, `0x2f931b4`/`0x2f938cc`) succeeds because all 31 daemons' profile names exist in `22H390`, and `set_container` (`0x2f90fd4` called at `0x2f8e198`) begins with `0x2f90ff4: cbz x20, 0x2f91054`, cleanly returning `0` whenever `ctx.container_path` (`[sp, #0x70]`) is `NULL`.

### 3.3 `24B156` Removal of Kernel Container Upcall

Extracting `24B156` `kernelcache.release.iphone12` via `liter8 im4p extract` (67,862,528-byte Mach-O `kc24.bin`) and scanning strings confirms iOS 27 removed this entire kernel upcall subsystem (while `24B156` `Sandbox.kext` `0x2f7a680..0x2f7a850` proceeds directly from profile application to container parameter / executable binding without calling `containermanagerd`):

| String / Symbol Marker | `22H390` Count | `24B156` (`kc24.bin`) Count |
| --- | --- | --- |
| `failed to upcall to containermanagerd` | `1` | **`0`** |
| `HOST_CONTAINERD_PORT` | `1` | **`0`** |
| `CM_KERN_REQUEST` | `9` | **`0`** |
| `expects container but none provided` | `1` | **`0`** |
| `container list get:` | `1` | **`0`** |

---

## 4. Secondary Investigation: `_process_matches_constraint` (`6x` on Console)

Disassembly of `22H390` `AMFI` confirms `_process_matches_constraint` lives in `mac_syscall` command `0x66` (`0x2191e08..0x2192674`) — **distinct** from `KernelAMFIResolver`'s `launch-constraints` hook at `0x218b588`:

1. `0x2191efc..0x2191f20` handles `cmd == 0x66`, copying in a `0x40`-byte input struct and calling `0x218be40(in_buf, a1, a2, &result_buf)`.
2. `0x218be40` parses an LWCR constraint (`0x21941f4`), looks up `pid` / `pidversion` (`0x1322b28` / `0x13236c8`), rejects non-`0`/`0xff` constraint categories (`0x218bfec..0x218c0a0`: `"Constraint categories are not supported when matching against a running process (cc:%lld)"`, `w19 = 0x16`), or calls `0x2184860` (`_proc_satisfies_constraint`). On mismatch/error, it formats an error string at `result_buf + 4` and sets `[result_buf] = error_len` (`0x218bdd8`).
3. Back in `0x219262c..0x219264c`:

```asm
0x219262c: b9400288  ldr  w8, [x20]              ; result.error_len
0x2192630: 34000108  cbz  w8, 0x2192650          ; no error string -> silent
0x2192634: 91001288  add  x8, x20, #0x4
0x2192638: f0ff1ac9  adrp x9, page_fo=0x4ed000
0x219263c: 911c1929  add  x9, x9, #0x706         ; "_process_matches_constraint"
0x2192640: a90023e9  stp  x9, x8, [sp]
0x2192644: f0ff1ac0  adrp x0, page_fo=0x4ed000
0x2192648: 911ef000  add  x0, x0, #0x7bc         ; "%s: error: %s\n"
0x219264c: 97ccfb72  bl   0x14d1414              ; IOLog
```

**Impact assessment:**
- `_process_matches_constraint` is **not** an `execve` kill path and explains **0** of the 979 `9/0x8` exits. Both `22H390` and `24B156` (`kc24.bin`) contain `"_process_matches_constraint"` (`1`) and `"Constraint categories are not supported"` (`1`).
- **Unverified remainder:** `h27_logs/` lacks the kernel console/dmesg log, so the exact six `%s` diagnostic strings (e.g., `"No process found..."` vs `"Constraint categories..."` vs `"Requirement not satisfied..."`) and whether any `24B156` userland client rejects an operation based on the returned `0x404`-byte `constraint_match_result_t` once Track 1 daemons survive boot remain **unverified**. Capturing kernel serial/console output after applying Track 1's fix is the minimal discriminating check before deciding whether any LWCR constraint action is ever needed.

---

## 5. Design Options & Trade-off Comparison

| Option | Target & Patch | Pros | Cons / Risks | Verdict |
| --- | --- | --- | --- | --- |
| **Option 1** | Stub `mpo_cred_label_update_execve` (`0x2f910f8`) entry to `return 0` | Single-function stub | Skips all execve Seatbelt initialization: leaves `xpcproxy`'s parent sandbox label intact, skips `sugid`/untrusted guards, Mach filter flags, `com.apple.sandbox.executable` binding, and profile teardown | **Reject** |
| **Option 2 (Recommended)** | Inside `mpo_cred_label_update_execve`, replace `bl container_upcall` (`0x2f91ec8`: `94003dce`) with `mov w0, #0` (`52800000`) | **1 instruction (4 bytes)**; touches zero PAC/BTI pads; keeps `check_container_entitlements` (`0x2fa0de4`) and `cs_identity != NULL` check (`0x2f91eb8`); skips dead Mach packet allocation & `HOST_CONTAINERD_PORT` log spam; PC-independent encoding (`mov w0, #0`); `cbz w0, 0x2f91e1c` naturally flows into `sandbox_apply` | Assumes `container_upcall` is invoked via a single `BL` immediately followed by `cbz w0` and `"failed to upcall to containermanagerd..."` `ADRP+ADD` (fail-closed if inlined) | **Select** |
| **Option 3** | Stub `container_upcall` (`0x2fa1600`) entry via `ARM64.stubStart` to `mov w0, #0; ret` | Semantically identical on `22H390` (sole caller `0x2f91ec8`, no indirect callers) | Requires **2 patch records**; modifies function prologue/PAC (`pacibsp; sub sp`) instead of a single call site; could silently affect a hypothetical second caller on another build | **Runner-up** |

### Why `0x2f91ec8` Beats Sibling Inline Sites in Option 2

- **`0x2f91e18` (`b.hs 0x2f91e7c` -> `nop`):** Skips `check_container_entitlements` (`0x2fa0de4`), throwing away free in-kernel wildcard container parameter caching (`0x2f92ecc`) and default `container_path` derivation (`0x2fa0e04..0x2fa0e34`) when `container-required == 1`.
- **`0x2f91eb8` (`ldr x8, [sp, #0xc0]` -> `b 0x2f91e1c`):** Bypasses the `cs_identity == NULL` guard (`0x2f91ebc -> 0x2f91ee4` `"attempting to use a container without a code signing identity."`) and requires encoding a negative PC-relative branch.
- **`0x2f91ecc` (`cbz w0, 0x2f91e1c` -> `b 0x2f91e1c`):** Still invokes `0x2fa1600`, allocating/packing a Mach request buffer, calling `host_get_special_port(..., 25)` at `0x2f9faf0`, and spamming `"Failed to get the HOST_CONTAINERD_PORT port: %d"` (`0x2f9fb10`) into the kernel log on every spawn.
- **`0x2f91ec8` (`bl 0x2fa1600` -> `mov w0, #0`):** Keeps `0x2fa0de4` and `[sp, #0xc0] != NULL` intact, avoids calling `0x2fa1600` entirely, emits no log spam, requires no branch displacement calculation, and sets `w0 = 0` for the adjacent `cbz w0, 0x2f91e1c`.

### Architectural Isolation & Zero Overlap

- Adding `resolveSkipContainerUpcallPatch` inside [KernelHybridSandboxResolver.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelHybridSandboxResolver.swift) (`kernel-hybrid-sandbox`) keeps the patch **strictly scoped to `boot-hybrid-sep`** (`KernelBootHybridSEPResolver` in [KernelPlanResolvers.swift](file:///Users/tretrauit/Documents/code/Liter8/Sources/Liter8Core/Resolvers/Kernel/KernelPlanResolvers.swift#L160-L180)). `KernelSandboxResolver`, `KernelSandboxCompatibilityResolver`, `KernelBootWithSEPResolver`, and all non-hybrid plans remain byte-for-byte unchanged.
- Verified against all `324` records in `/Users/tretrauit/Documents/code/firmware-research/work-d331pap-hybrid27/patch-records/boot-kernel.json`: offset `0x2f91ec8` (`4` bytes) has **zero overlap** with every existing patch (`kernel.hybrid-sandbox.eval-allow` is at `0x2f8623c`, `kernel.hybrid-sandbox.skip-syscall-masks` is at `0x2f8c8c8`).

---

## 6. Semantic Anchor Discovery & Patch Specification

### 6.1 Discovery Algorithm (Zero Hardcoded Runtime Offsets)

Implement `resolveSkipContainerUpcallPatch(in image: BinaryImage, layout: MachOLayout) throws -> PatchRecord` inside `KernelHybridSandboxResolver`:

1. **Unique Primary String Anchor:**
   - Search `image.findAll(utf8: "failed to upcall to containermanagerd for a platform app", nulTerminated: true)`.
   - Require `count == 1` (else throw `PatchfinderError.missingAnchor` / `PatchfinderError.ambiguousAnchor`).
   - *Observed in `22H390`:* `1` match at file offset `0x912e65` (`VA 0xfffffff007916e65`).
2. **Unique Executable `ADRP+ADD` Cross-Reference:**
   - Call `try layout.adrpAddReferences(toFileOffset: stringOffset)` (which scans `layout.executableFileRanges` using runtime VM addresses and tracks `ADRP`+`ADD` register pairing; necessary because `0x2f91ed0` and `0x2f91ee4` share `ADRP x8, page_fo=0x912000`).
   - Require `xrefs.count == 1` (else throw `PatchfinderError.missingAnchor` / `PatchfinderError.ambiguousAnchor`).
   - Let `adrpOffset = xrefs[0].adrpOffset`, `addOffset = xrefs[0].addOffset`.
   - *Observed in `22H390`:* `1` xref `(adrpOffset: 0x2f91ed0, addOffset: 0x2f91ed4)`.
3. **Function Window & Surrounding CFG Validation (Fail-Closed):**
   - Require `adrpOffset >= 16`. Resolve `fnStart = ARM64.functionStart(beforeOrAt: adrpOffset, in: image, layout: layout)` (nil -> `missingAnchor`), `fnEnd = ARM64.nextFunctionStart(after: fnStart, in: image, layout: layout)`, and `blOffset = adrpOffset - 8 > fnStart`, `addOffset + 4 < fnEnd`.
   - Verify `cbzWord` at `cbzOffset = adrpOffset - 4` is `CBZ W0, #imm19` (`cbzWord & 0xFF00_001F == 0x3400_0000`), and decode `successTarget = ARM64.conditionalTarget(instruction: cbzWord, at: cbzOffset)` verifying `fnStart <= successTarget < blOffset`.
   - Verify `[addOffset + 4]` is an unconditional `B` (`(errBranchWord & 0xFC00_0000) == 0x1400_0000`) whose decoded `ARM64.directBranchTarget` lies in `fnStart..<fnEnd`.
   - Verify argument setup immediately before `blOffset` (`adrpOffset - 16` and `adrpOffset - 12`, in either order): one `ADD X1, SP, #imm12` (`(w & 0xFF80_03FF) == 0x9100_03E1`) and one `MOV X0, Xn` (`(w & 0xFFE0_FFE0) == 0xAA00_03E0` with `Rn` non-zero/non-SP).
   - **Secondary domain cross-check:** verify `"attempting to use a container without a code signing identity."` is unique in `image` and has an `ADRP+ADD` reference inside `fnStart..<fnEnd` (`0x2f91ee4 / 0x2f91ee8` in `22H390`).
4. **Patch Site Verification & Idempotency:**
   - Read `patchWord = try image.readUInt32(at: blOffset)`.
   - **Clean state:** require `let target = ARM64.branchLinkTarget(instruction: patchWord, at: blOffset)` (`(patchWord & 0xFC00_0000) == 0x9400_0000`) with `target != fnStart` and `layout.executableFileRanges.contains(where: { $0.contains(target) })`. Emit:
     - `id`: `"kernel.hybrid-sandbox.skip-container-upcall"`
     - `component`: `"kernel"`
     - `offset`: `blOffset`
     - `original`: `patchWord`
     - `replacement`: `ARM64.movW0Zero` (`0x5280_0000`)
   - **Already-applied state:** if `patchWord == ARM64.movW0Zero`, verify `KernelHybridSandboxResolverTests`'s re-resolve convention (`secondResolve` in [KernelHybridSandboxResolverTests.swift](file:///Users/tretrauit/Documents/code/Liter8/Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridSandboxResolverTests.swift#L45)): emit `original: ARM64.movW0Zero, replacement: ARM64.movW0Zero` (or keep matching `eval-allow`/`skip-syscall-masks`). Note `GuardedPatchApplier.apply` handles `found == replacementBytes` on clean-resolved records via `.alreadyApplied` and `found == originalBytes == replacementBytes` via byte-identical no-op.
   - **Any other pre-image:** fail closed (`PatchfinderError.missingAnchor`).

### 6.2 Decoded Original vs Replacement Word & ABI/PAC Safety

| Offset (`22H390`) | State | Word (BE hex) | Bytes (LE) | Decoded ARM64 | Fixed / Variable Bits |
| --- | --- | --- | --- | --- | --- |
| `0x2f91ec8` | Original | `0x94003dce` | `ce3d0094` | `bl 0x2fa1600` (`+0xf738`) | `[31:26]=100101` (`BL`), `[25:0]=imm26` |
| `0x2f91ec8` | Replacement | `0x52800000` | `00008052` | `mov w0, #0` (`MOVZ W0, #0`) | Exact constant `0x5280_0000` (`ARM64.movW0Zero`) |

- **BTI / PAC safety:** Neither `mpo_cred_label_update_execve` entry (`0x2f910f8`: `pacibsp`), `0x2f91af8..0x2f91b10` (`retab`), nor `0x2f91e1c` target is modified. No `BTI` landing pad is removed or created.
- **Calling-convention & register liveness:** `x0` and `x1` held temporary arguments (`cred`, `&ctx`) strictly for the removed `bl`. Setting `w0 = 0` zero-extends into `x0 = 0` (matching an `int` return `0` from `container_upcall`). At `0x2f91ecc`, `cbz w0, 0x2f91e1c` reads `w0`, immediately branches to `0x2f91e1c` where `w8` is overwritten (`ldrb w8, [sp, #0x98]`), and `0x2f91e58..0x2f91e68` uses only `sp`, `x22`, `x21` (callee-saved) to call `sandbox_apply` (`0x2f8e00c`). No caller-saved register (`x1..x18`) is live across `0x2f91ec8..0x2f91ecc`.

### 6.3 Cross-Feature & Edge-Case Review

- **Disabled / non-hybrid builds (`boot-sep`, `boot-public`, `restore`):** Untouched; `KernelHybridSandboxResolver` runs only inside `KernelBootHybridSEPResolver` (`boot-hybrid-sep`).
- **Unsandboxed (`[sp, #0x60] == 0`) or compiled-profile (`== 1`) binaries:** Bypass `0x2f91e18` identically to stock.
- **Named profile with `container-required == 1`:** `check_container_entitlements` (`0x2fa0de4`) still runs at `0x2f91e84` and derives `[sp, #0x70]` via `0x2f92db8` when `ustate` is available. If `[sp, #0x70]` remains `NULL`, `0x2f91e30..0x2f91e54` logs a non-fatal level-1 `"expects container..."` warning and proceeds to `sandbox_apply` -> `set_container` (`0x2f90fd4`), which returns `0` cleanly.
- **Unsigned binary attempting container use (`cs_identity == NULL`):** `[sp, #0xc0]` check at `0x2f91eb8..0x2f91ebc` still executes and rejects (`0x2f91ee4`) rather than silently opening containers to unsigned code.
- **Secondary `0x2f9faa8` caller (`"container list get: %s, %s, %llu"` at `0x2f7f9d8`):** Remains fail-safe; returns error from `mpc_syscall` cleanly without killing the caller.
- **Unverified runtime hypothesis (on-device check needed):** Because `eval-allow` is already active in `boot-hybrid-sep`, skipping `container_upcall` should allow sandboxed system daemons to exec cleanly, **unless** a daemon reads its own Seatbelt container parameter (`com.apple.sandbox.container`) directly via kernel `sandbox_query`/extension tokens when `ctx.container_path` was only supplied by `HOST_CONTAINERD_PORT` rather than `containermanagerd` XPC. That can only be confirmed on hardware after Track 1 unblocks those 31 daemons.

---

## 7. Verification & Test Plan

### 7.1 Unit & Fixture Tests (Required on Implementation)

1. **`SyntheticHybridSandboxKernel` in [KernelHybridSandboxResolverTests.swift](file:///Users/tretrauit/Documents/code/Liter8/Tests/Liter8CoreTests/Resolvers/Kernel/KernelHybridSandboxResolverTests.swift):**
   - Add a `writeContainerUpcallSite` builder block matching the exact pattern (`mov x0, x22; add x1, sp, #0x60; bl container_upcall; cbz w0, successTarget; adrp+add upcallErr; b failTarget`, plus unique `"attempting to use a container without a code signing identity."` reference in the same function).
   - Positive assertion: `KernelHybridSandboxResolver().resolve(in:)` returns 3 records ending with `"kernel.hybrid-sandbox.skip-container-upcall"`, with `original == 0x94003dce`-shaped `BL` bytes and `replacement == 0x52800000`, `GuardedPatchApplier` succeeds cleanly and reports `.alreadyApplied` on re-application, and `resolve(in: patched)` obeys the resolver's idempotency contract.
   - **Negative tests (fail-closed `PatchfinderError` assertions):**
     - `omitContainerUpcallString` -> `.missingAnchor`
     - `duplicateContainerUpcallString` -> `.ambiguousAnchor`
     - `duplicateContainerUpcallXref` -> `.ambiguousAnchor`
     - Non-`BL` / unexpected instruction at `adrpOffset - 8` (e.g., `nop` instead of `bl` or `mov w0, #0`) -> `.missingAnchor`
     - Non-`CBZ W0` (or `CBNZ W0`, or out-of-function `cbz` target) at `adrpOffset - 4` -> `.missingAnchor`
     - Missing `MOV X0, Xn` + `ADD X1, SP, #imm` setup before `blOffset` -> `.missingAnchor`
     - Missing/external `B <failTarget>` at `addOffset + 4` or missing secondary CS-identity anchor -> `.missingAnchor`
2. **Real `22H390` Kernelcache & Composition Tests:**
   - Update real-`22H390` assertion in `KernelHybridSandboxResolverTests.swift` from 2 records to 3 records (`eval-allow`, `skip-syscall-masks`, `skip-container-upcall`) and verify zero offset overlap.
   - Update `test22H390BootHybridSEPComposesAndAppliesAllRecords` in [ReleaseFixtureTests.swift](file:///Users/tretrauit/Documents/code/Liter8/Tests/Liter8CoreTests/Resolvers/ReleaseFixtureTests.swift#L590-L629) (`records.count` `278 -> 279` and `records.suffix(5)` including `"kernel.hybrid-sandbox.skip-container-upcall"`).
   - Confirm `KernelBootWithSEPResolver` / `KernelSandboxResolver` / `KernelSandboxCompatibilityResolver` counts and fixture hashes remain unchanged.
   - Run `make test` and `make test-full` (when `LITER8_FIXTURE_ROOT` / `22H390` fixture is present) with direct exit-status inspection.

### 7.2 Hardware Boot Verification (Post-Implementation)

1. Boot `d331pap` with regenerated `boot-hybrid-sep` kernelcache and capture both `launchd.log` and kernel serial/console output.
2. Verify **0** `(namespace: 9 code: 0x8) - OS_REASON_EXEC` exits across all 31 previously killed daemons (`backboardd`, `cfprefsd`, `locationd`, `lockdownd`, `CommCenter`, `bluetoothd`, `osanalyticshelper`, etc.) and check whether `cfprefsd` lookup succeeds cleanly.
3. Inspect the 6 `_process_matches_constraint: error: %s` lines in the serial/console log to verify whether they are benign or require follow-up analysis.
