# Userspace Reboot (`reboot3` / `ldrestart`), Kernel Persistence, and Procursus Rootless Conventions (`iPhone11,6` / `d331pap`, A12 T8020, `22H390`)

> Research note framed for **iPhone XS Max (`iPhone11,6` / `d331pap`, A12 `t8020`, chip `0x8020`, board `0x1A`) on iOS 18.7.12 (`22H390`, kernel `xnu-11417.140.69.706.66~1`, iBoot `11881.140.96`)** (with sibling `iPhone11,4` / `d331ap`, board `0x0A`, and validated `iPhone12,1` / `n104ap` iOS 27 contrasted as reference). Profile `iphone11,6-d331pap-22H390` is **`.experimental` in `DeviceWorkflowRegistry`; the maintainer reports `iPhone11,6` / `d331pap` on `22H390` as hardware-tested on `main` (erase restore, normal boot, reboot, and `--with-sep` live SEPOS/activation/iCloud), but no device-run record exists under `docs/runs/` yet and `iPhone11,4` / `d331ap` remains unconfirmed** ([`Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L963`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L963), [`docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L10-L16`](../runs/IPHONE11_6_22H390_RUNBOOK.md#L10-L16)).
>
> Backed by primary GitHub sources (pinned to exact commit SHAs) and local Liter8 repository evidence. Any runtime or closed-source Apple/jailbreak detail not present in an inspected public source — and any observation measured only on `n104` — is explicitly labeled **UNVERIFIED** (or **`measured on n104, UNVERIFIED on d331`**).

---

## 1. XNU Syscall Surface vs. Userspace `reboot3` (`<reboot2.h>`)

### 1.1 `reboot3` and `RB2_*` Do Not Exist in XNU

XNU exposes **no** `reboot3` system call and **no** `RB2_*` flags in kernel headers or the syscall table. Checked in `apple-oss-distributions/xnu` at `xnu-12377.1.9` (`f6217f891ac0bb64f3d375211650a4c1ff8ca1ea`), as well as checked across `xnu-8019.80.24`, `xnu-10002.1.13`, and `xnu-11215.1.10` (`bsd/kern/kern_boot.c` also does not exist):

- **Syscall table** — [`bsd/kern/syscalls.master`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/syscalls.master#L109) ([L109](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/syscalls.master#L109), [L675](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/syscalls.master#L675)):
  ```c
  109: 55	AUE_REBOOT	ALL	{ int reboot(int opt, char *msg) NO_SYSCALL_STUB; }
  ...
  675: 445	AUE_USRCTL	ALL	{ int usrctl(uint32_t flags); }
  ```
- **Kernel/syscall header & `RB_*` flags** — [`bsd/sys/reboot.h`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/sys/reboot.h#L77-L171):
  ```c
  77: #define RB_AUTOBOOT     0       /* flags for system auto-booting itself */
  79: #define RB_ASKNAME      0x01    /* ask for file name to reboot from */
  80: #define RB_SINGLE       0x02    /* reboot to single user only */
  81: #define RB_NOSYNC       0x04    /* dont sync before reboot */
  82: #define RB_HALT         0x08    /* don't reboot, just halt */
  83: #define RB_INITNAME     0x10    /* name given for /etc/init */
  84: #define RB_DFLTROOT     0x20    /* use compiled-in rootdev */
  85: #define RB_ALTBOOT      0x40    /* use /boot.old vs /boot */
  86: #define RB_UNIPROC      0x80    /* don't start slaves */
  87: #define RB_SAFEBOOT     0x100   /* booting safe */
  88: #define RB_UPSDELAY 0x200   /* Delays restart by 5 minutes */
  89: #define RB_QUICK        0x400   /* quick and ungraceful reboot with file system caches flushed*/
  90: #define RB_PANIC        0x800   /* panic the kernel */
  91: #define RB_PANIC_ZPRINT 0x1000   /* add zprint info to panic string */
  92: #define RB_PANIC_FORCERESET 0x2000   /* do force-reset panic */
  ...
  103: int usrctl(uint32_t flags);
  105: int reboot(int howto);
  108: int reboot_np(int howto, const char *message);
  113: int panic_with_data(uuid_t uuid, void *addr, uint32_t len, uint32_t flags, const char *msg);
  ...
  160: int     reboot_kernel(int, char *);
  ...
  169: int get_system_inshutdown(void);
  170: int get_system_inuserspacereboot(void);
  ```
- **Userspace `libSystem` wrapper** — [`libsyscall/wrappers/reboot.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libsyscall/wrappers/reboot.c#L26-L39):
  `reboot(int howto)` calls `__reboot(howto, NULL);`, and `reboot_np(int howto, const char *msg)` calls `__reboot(howto, msg);`.

### 1.2 XNU `reboot(2)` and `reboot_kernel()`: Root + MAC Check, No Entitlement, Hardware-Only

In [`bsd/kern/kern_xxx.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_xxx.c#L106-L160), syscall #55 `reboot()` enforces:
1. **Superuser check (`suser`)**, bypassed only on `DEVELOPMENT || DEBUG` kernels when `RB_PANIC` is set:
   ```c
   114: 	if ((error = suser(kauth_cred_get(), &p->p_acflag))) {
   115: #if (DEVELOPMENT || DEBUG)
   116: 		if (uap->opt & RB_PANIC) {
   117: 			/* clear 'error' to allow non-root users to call panic on dev/debug kernels */
   118: 			error = 0;
   119: 		} else {
   ...
   ```
2. **MAC Framework check** (`mac_system_check_reboot`, skipped only on `DEVELOPMENT || DEBUG` with `RB_PANIC`):
   ```c
   148: 	error = mac_system_check_reboot(current_cached_proc_cred(p), uap->opt);
   ```
   Implemented in [`security/mac_system.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/security/mac_system.c#L142-L156):
   ```c
   153: 	MAC_CHECK(system_check_reboot, cred, howto);
   ```
   Notice that **`reboot()` has no `IOCurrentTaskHasEntitlement(...)` check** (contrast with `sys_panic_with_data()` in the same file at L179, which explicitly calls `IOCurrentTaskHasEntitlement(EXTPANICLOG_ENTITLEMENT)`).
3. **Full hardware shutdown/reboot/panic only**: `reboot()` sets `P_REBOOT` (`kern_xxx.c:154`) and invokes `reboot_kernel(uap->opt, message)` (`bsd/kern/kern_shutdown.c:186-360`), which handles `RB_PANIC`, filesystem unmount/sync, `if_down_all()`, and `host_reboot(host_priv_self(), hostboot_option)` (`kern_shutdown.c:355`). `reboot(2)` **never** performs a userspace reboot.

### 1.3 XNU `usrctl(2)` and Userspace-Reboot Sysctls

Userspace reboot kernel-side resets are performed by syscall #445 `usrctl(uint32_t flags)` ([`bsd/kern/kern_xxx.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_xxx.c#L232-L293)):
```c
232: static int
233: usrctl_full(void)
234: {
235: 	reset_osvariant_status();
236: 	reset_osreleasetype();
...
239: 	atm_reset();
...
243: 	/*
244: 	 * We're doing a user space reboot.  We are guaranteed that the
245: 	 * external identity resolver is gone, so ensure that everything
246: 	 * comes back up as with fresh-boot just in case it didn't go
247: 	 * down cleanly.
248: 	 */
249: 	kauth_resolver_identity_reset();
...
252: 	OSKextResetAfterUserspaceReboot();
253: 	int shm_error = pshm_cache_purge_all();
254: 	int sem_error = psem_cache_purge_all();
255:
256: 	zone_gc_drain();
257: 	pmap_release_pages_fast();
258:
259: 	return shm_error != 0 ? shm_error : sem_error;
260: }
...
281: int
282: usrctl(struct proc *p, struct usrctl_args *uap, __unused int32_t *retval)
283: {
284: 	if (p != initproc) {
285: 		return EPERM;
286: 	}
287:
288: 	if (uap->flags == 0) {
289: 		return usrctl_full();
290: 	} else {
291: 		return usrctl_logout((uid_t)uap->flags);
292: 	}
293: }
```
`usrctl()` checks **only** `p != initproc` (PID 1); no separate entitlement is checked in XNU. XNU also exposes three relevant sysctls:
- `kern.willuserspacereboot` ([`libkern/c++/OSKext.cpp`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libkern/c++/OSKext.cpp#L1697-L1721), [`L17000-L17016`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libkern/c++/OSKext.cpp#L17000-L17016)): `CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED` (standard sysctl root write permission). Writing a changed value calls `OSKext::setWillUserspaceReboot()`, which runs `OSKext::willShutdown()`, `IOService::setWillUserspaceReboot()`, and `gIOCatalogue->terminateDriversForUserspaceReboot()`. Later, `usrctl_full()` calls `OSKextResetAfterUserspaceReboot()` to clear console users, reset `gIOCatalogue`, call `IOService::userSpaceDidReboot()`, and re-enable kext load/unload.
- `kern.userspacereboottime` & `kern.userspacerebootpurpose` ([`bsd/kern/kern_sysctl.c`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_sysctl.c#L6685-L6717)): writable **only** by PID 1 (`proc_getpid(req->p) != 1`) and readable **only** with entitlement `"com.apple.private.kernel.userspacereboot-info-read-only"`.

### 1.4 Where `reboot3` and `RB2_*` Actually Live: Userspace `<reboot2.h>` (`libxpc` / `launchd` IPC)

`reboot2()` / `reboot3()` and the `RB2_*` / `RB3_*` constants belong to **userspace `<reboot2.h>`** (part of `liblaunch` / `libxpc`), not XNU:
- **Apple OSS `launchd`** (`apple-oss-distributions/launchd`, `d448a1c8f70a61202f8705f94337f686b87c30c4`), [`liblaunch/reboot2.h`](https://github.com/apple-oss-distributions/launchd/blob/d448a1c8f70a61202f8705f94337f686b87c30c4/liblaunch/reboot2.h#L30-L35):
  ```c
  30: #define RB2_FULLREBOOT	0x8000000000000000llu
  ...
  35: void *reboot2(uint64_t flags);
  ```
- **Apple OSS `system_cmds`** (`408bba7453608006b89772db185defbac8fe2fd0`), [`reboot/reboot.c`](https://github.com/apple-oss-distributions/system_cmds/blob/408bba7453608006b89772db185defbac8fe2fd0/reboot/reboot.c#L74) ([L318-L319](https://github.com/apple-oss-distributions/system_cmds/blob/408bba7453608006b89772db185defbac8fe2fd0/reboot/reboot.c#L318-L319)) and [`shutdown/shutdown.c`](https://github.com/apple-oss-distributions/system_cmds/blob/408bba7453608006b89772db185defbac8fe2fd0/shutdown/shutdown.c#L531):
  ```c
  318: 	// launchd(8) handles reboot.  This call returns NULL on success.
  319: 	exit(reboot3(howto) == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
  ```
- **Apple OSS `OpenSSH`** (`f386b2e948280f6ecac875329c0b56020821d558`), [`sshd-fvunlock/reboot3.m`](https://github.com/apple-oss-distributions/OpenSSH/blob/f386b2e948280f6ecac875329c0b56020821d558/sshd-fvunlock/reboot3.m#L1-L6) and **`pam_modules`** (`a8705983365bdb9b5c6c1ff5fd55c321dc01deec`), [`modules/pam_basesystem/pam_basesystem.m`](https://github.com/apple-oss-distributions/pam_modules/blob/a8705983365bdb9b5c6c1ff5fd55c321dc01deec/modules/pam_basesystem/pam_basesystem.m#L200): both `#include <reboot2.h>` and call variadic `reboot3(flags, arg1)` (e.g., `reboot3(RB3_PIVOTROOT, PIVOT_MOUNT_PATH)`).
- **Apple `security-pcc`** (`785eeabb6dc076cd94b620436296bc45987d9020`), [`darwinOSBits/DarwinInit/DarwinInitBridging/BridgingHeader.h`](https://github.com/apple/security-pcc/blob/785eeabb6dc076cd94b620436296bc45987d9020/darwinOSBits/DarwinInit/DarwinInitBridging/BridgingHeader.h#L26) ([L53-L54](https://github.com/apple/security-pcc/blob/785eeabb6dc076cd94b620436296bc45987d9020/darwinOSBits/DarwinInit/DarwinInitBridging/BridgingHeader.h#L53-L54)) and [`DInitUSR.swift`](https://github.com/apple/security-pcc/blob/785eeabb6dc076cd94b620436296bc45987d9020/darwinOSBits/DarwinInit/Models/DInitUSR.swift#L41-L60): confirms exact Apple SDK macro names `RB2_USERREBOOT`, `RB3_USERREBOOT_PURPOSE`, `RB3_USERREBOOT_PURPOSE_ENTER_REM`, and `RB3_USERREBOOT_PURPOSE_ENTER_REM_DEVELOPMENT`.
- **Hex values of `RB2_*` constants**: Because Apple closed-sourced `launchd`/`libxpc` before introducing `RB2_USERREBOOT`, Apple's own header definition of `0x2000000000000000ULL` in `<reboot2.h>` is **UNVERIFIED** directly in Apple OSS source. However, the literal `0x2000000000000000llu` (`(uint64_t)1 << 61`) is independently used identically across:
  - [`ProcursusTeam/launchctl`](https://github.com/ProcursusTeam/launchctl/blob/9b5578348f69001c765bfd35aa2a38e3af3dc1fd/reboot.c#L36-L41):
    ```c
    36: int reboot3(uint64_t flags, ...);
    38: #define RB2_USERREBOOT (0x2000000000000000llu)
    39: #define RB2_OBLITERATE (0x4000000000000000llu)
    40: #define RB2_FULLREBOOT (0x8000000000000000llu)
    41: #define ITHINK_HALT (0x8000000000000008llu)
    ```
  - [`opa334/Dopamine/BaseBin/jbctl/src/main.m`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/jbctl/src/main.m#L11-L12) and [`watchdoghook/src/main.m`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/watchdoghook/src/main.m#L9-L10): `#define RB2_USERREBOOT (0x2000000000000000llu)`
  - [`palera1n/jbinit/src/systemhook/main.c`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/systemhook/main.c#L475-L481): defines `RB2_USERREBOOT (0x2000000000000000llu)` plus `ITHINK_PURPOSE (0x0100000000000000llu)`.

| Constant / Prototype | Value / Signature | Source Status |
| --- | --- | --- |
| `RB2_USERREBOOT` | `0x2000000000000000llu` | Symbol in `apple/security-pcc`; hex in `ProcursusTeam/launchctl`, `Dopamine`, `palera1n/jbinit` (Apple `<reboot2.h>` header literal **UNVERIFIED**) |
| `RB2_OBLITERATE` | `0x4000000000000000llu` | `ProcursusTeam/launchctl`, `palera1n/jbinit` |
| `RB2_FULLREBOOT` | `0x8000000000000000llu` | `apple-oss-distributions/launchd/liblaunch/reboot2.h:30` |
| `RB3_USERREBOOT_PURPOSE` | `0x0100000000000000llu` (`ITHINK_PURPOSE` in `palera1n`) | Symbol in `apple/security-pcc`; hex candidate in `palera1n/jbinit` (Apple literal **UNVERIFIED**) |
| `reboot3(...)` | `int reboot3(uint64_t flags, ...);` | Returns `0` on success (`system_cmds/reboot/reboot.c:319`, `OpenSSH/sshd-fvunlock/reboot3.m:5`) |

---

## 2. How `launchd` / `libsystem` (`libxpc`) Triggers Userspace Reboot

1. **Historical Apple OSS `launchd` IPC (`reboot2`)**:
   In `apple-oss-distributions/launchd` (`d448a1c8f70a61202f8705f94337f686b87c30c4`), [`src/core.c`](https://github.com/apple-oss-distributions/launchd/blob/d448a1c8f70a61202f8705f94337f686b87c30c4/src/core.c#L8600-L8648) handles `reboot2` via Mach MIG (`job_mig_reboot2`), checking caller root (`ldc->euid == 0 || j->embedded_god`), storing `root_jobmgr->reboot_flags = (int)flags`, and calling `launchd_shutdown()`.
2. **Modern iOS/macOS `reboot3` & Entitlement Checks**:
   Modern `libxpc` (`reboot3()`) and `launchd` (PID 1) are closed-source (**UNVERIFIED** inside Apple source), so the exact flag-bit mask and internal XPC message schema inside `libxpc` are inferred from verified callers and `launchd` hooks:
   - **Standard invocation**: Callers pass `RB2_USERREBOOT` (`0x2000000000000000llu`) alone (`launchctl/reboot.c:52-60`: `launchctl reboot userspace` -> `reboot3(RB2_USERREBOOT)`; `Dopamine/BaseBin/jbctl/src/main.m:597`), or `RB2_USERREBOOT | RB3_USERREBOOT_PURPOSE` with an integer purpose (`apple/security-pcc/DInitUSR.swift:56`, `palera1n/jbinit/src/payload/jailbreakd/reboot3.c:78-79`).
   - **Private entitlement requirement (`com.apple.private.xpc.launchd.userspace-reboot`)**: Unlike XNU `reboot(2)`, `reboot3(RB2_USERREBOOT)` **does require** a private entitlement checked by `launchd` in userspace:
     - [`ProcursusTeam/Procursus/build_misc/entitlements/launchctl.xml`](https://github.com/ProcursusTeam/Procursus/blob/b6185221bf1ce3dda8b4baeee61e75e3f7c7d399/build_misc/entitlements/launchctl.xml#L33-L50) explicitly grants `com.apple.private.xpc.launchd.reboot`, `com.apple.private.xpc.launchd.userspace-reboot`, and `platform-application`.
     - [`opa334/Dopamine/BaseBin/launchdhook/src/daemon_hook.m`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/launchdhook/src/daemon_hook.m#L62-L72) intercepts `launchd`'s `xpc_dictionary_get_value` lookup of `"com.apple.private.xpc.launchd.userspace-reboot"` on the caller's entitlements and falls back to `"com.apple.private.iowatchdog.user-access"` so `watchdogd` can initiate userspace reboots:
       ```c
       62: 	else if (!strcmp(key, "com.apple.private.xpc.launchd.userspace-reboot")) {
       ...
       68: 			if (!origValue) {
       69: 				// Allow watchdogd to do userspace reboots
       70: 				return xpc_dictionary_get_value_orig(xdict, "com.apple.private.iowatchdog.user-access");
       71: 			}
       ```
     - [`palera1n/jbinit/src/payload/jailbreakd/reboot3.c`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/payload/jailbreakd/reboot3.c#L47-L69) mirrors `launchd`'s policy before proxying `reboot3`: it requires `CS_PLATFORM_BINARY` and entitlement `"com.apple.private.xpc.launchd.userspace-reboot"` whenever `howto & RB2_USERREBOOT`.
3. **Observed `launchd` Sequence During Userspace Reboot**:
   - **Pre-teardown**: `launchd` sets `kern.userspacereboottime` / `kern.userspacerebootpurpose` (`kern_sysctl.c:6685-6717`, **UNVERIFIED** closed-source call site) and writes `kern.willuserspacereboot` (`OSKext.cpp:17000`, also verified hooked by Dopamine `launchdhook/src/main.m:82`), terminating IOKit/catalogue drivers prepared for userspace reboot.
   - **PID 1 self-re-exec**: After tearing down userspace services, `launchd` re-execs `/sbin/launchd` in-place via `posix_spawn` (with `POSIX_SPAWN_SETEXEC` -> XNU `cloneproc(old_task, NULL, p, CLONEPROC_EXEC)` in `bsd/kern/kern_exec.c:4189`; verified via Dopamine `spawn_hook.c:75` and palera1n `pspawn.c:52` both matching `!strcmp(path, executablePath)` on `/sbin/launchd`).
   - **Post-re-exec initialization**: The new `launchd` instance has `XPC_USERSPACE_REBOOTED` set in its environment (`palera1n/jbinit/src/payload_dylib/daemon.c:71,127`), calls XNU `usrctl(0)` (`kern_xxx.c:282-293`, restricted to `p == initproc`; exact call site in closed-source `launchd` **UNVERIFIED**), and reloads launch daemons / `sysstatuscheck` (`PerformAfterUserspaceReboot: true` in `daemon.c:130`).

---

## 3. Userspace Reboot Across Jailbreaks & Persistence Matrix

### 3.1 How Major Jailbreaks Implement Userspace Reboot / `ldrestart`

#### Dopamine (`opa334/Dopamine`, `5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88`)
- **Initiation**: `DOEnvironmentManager.m:455-458` spawns `jbctl reboot_userspace`, which calls `reboot3(RB2_USERREBOOT)` ([`BaseBin/jbctl/src/main.m`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/jbctl/src/main.m#L596-L597)). [`BaseBin/watchdoghook/src/main.m`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/watchdoghook/src/main.m#L28-L38) also hooks `IOWatchdog` selector 2 panics and turns them into `reboot3(RB2_USERREBOOT)`.
- **`launchd` re-exec interception (`spawn_hook.c`)**: [`BaseBin/launchdhook/src/spawn_hook.c`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/launchdhook/src/spawn_hook.c#L67-L125) catches `launchd` spawning itself (`!strcmp(path, executablePath)`):
  1. Sets `gInEarlyBoot = true`, tears down `hookd` (`hookd_provider_teardown()`), ensures `/usr/lib` fakelib is mounted (`ensure_fakelib_mounted()`).
  2. Calls `boomerang_stashPrimitives()` ([`BaseBin/launchdhook/src/boomerang.c`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/launchdhook/src/boomerang.c#L20-L59) + [`BaseBin/boomerang/src/main.c`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/boomerang/src/main.c#L12-L61)): spawns `/basebin/boomerang` (which calls `setsid()`), hands over `physrw`/`kcall`/`sysinfo` to `boomerang`, and `boomerang` calls `task_for_pid(..., 1, &launchdTaskPort)` + `mach_ports_register(launchdTaskPort, (mach_port_t[]){ MACH_PORT_NULL, MACH_PORT_NULL, serverPort }, 3)` so the post-exec `launchd` retains a send right in `registeredPorts[2]` across `POSIX_SPAWN_SETEXEC`, alongside `BOOMERANG_PID` in `environ`.
  3. Unmounts Developer Disk Image (`unmount("/System/Developer", MNT_FORCE)` on iOS 17+ or `unmount("/Developer", MNT_FORCE)`), applies any `STAGED_JAILBREAK_UPDATE`, and invokes original spawn with **`environ`** (preserving `DYLD_INSERT_LIBRARIES=<JBROOT>/basebin/launchdhook.dylib` and `DOPAMINE_INITIALIZED=1` set at `main.m:187-190`).
- **Post-re-exec recovery (`main.m`, `daemon_hook.m`)**: In [`BaseBin/launchdhook/src/main.m`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/launchdhook/src/main.m#L109-L195), constructor sees `getenv("DOPAMINE_INITIALIZED") != 0`, deletes `com.apple.NanoRegistry.NRRootCommander.volatile.plist` and `NRLaunchNotificationController.volatile.plist` (because they store a boot time and do not auto-wipe on userspace reboot), draws boot logo on `kern.willuserspacereboot`, calls `boomerang_recoverPrimitives()`, re-installs `litehook` / `hookd` / XPC / daemon / spawn hooks, removes `/System/Library/LaunchDaemons/com.apple.mtmergeprops.plist` in `daemon_hook.m:53` (so touch firmware is not reloaded on aftermarket panels), and generates a fresh `LAUNCHD_UUID` (`[NSUUID UUID].UUIDString.UTF8String`).

#### palera1n (`palera1n/jbinit`, `df653b8a4cc30cdc3bcec65d4aff0ed7b598da22`; `palera1n/palera1n`, `3ba32c40dbd90b9bcff1a71b5f9ee26c3388b0ad`; `palera1n/loader`, `9faf50968854aa47de65231e2985d60f6944d627`)
- **Initial cold boot**: `pongo_helper.c:60-70` uploads checkra1n KPF once into PongoOS before XNU boots. `fakedyld` patches `/usr/lib/dyld` into `/cores/usr/lib/dyld` and `execve`s `/sbin/launchd` with `DYLD_INSERT_LIBRARIES=/cores/payload.dylib` (`fakedyld.c:120-167`).
- **`reboot3` interposition**: Both `palera1n/loader` (`LREnvironment+reset.swift:50-52` -> `/cores/binpack/bin/launchctl reboot userspace`) and `p1ctl reboot-userspace` (`p1ctl/main.c:125-139`) trigger `RB2_USERREBOOT`. `systemhook`'s `DYLD_INTERPOSE(reboot3_hook, reboot3)` ([`src/systemhook/main.c`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/systemhook/main.c#L482-L518)) routes non-`jailbreakd` `RB2_USERREBOOT` calls via XPC (`JBD_CMD_PERFORM_REBOOT3`) to `jailbreakd`, where [`perform_reboot3`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/payload/jailbreakd/reboot3.c#L33-L86) validates `CS_PLATFORM_BINARY` + `com.apple.private.xpc.launchd.userspace-reboot`, calls `unmount("/Developer", MNT_FORCE)`, and invokes real `reboot3`.
- **PID 1 re-exec**: [`src/payload_dylib/pspawn.c`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/payload_dylib/pspawn.c#L48-L70) catches `!strcmp(path, executablePath)` and passes `envp` (keeping `DYLD_INSERT_LIBRARIES=/cores/payload.dylib`, while patched `/cores/usr/lib/dyld` remains in RAM/cores). After re-exec, [`daemon.c`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/payload_dylib/daemon.c#L71-L75) detects `getenv("XPC_USERSPACE_REBOOTED") != NULL`, passes `-u` (`payload_option_userspace_rebooted`) to `/cores/payload` and configures `sysstatuscheck` with `PerformAfterUserspaceReboot: true` and `RebootOnSuccess: true` (`daemon.c:127-135`). [`prelaunchd.c`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/payload/loader/prelaunchd.c#L38-L53) skips mounting `/cores/binpack` and `loader.dmg` when `-u` is set, and [`xpc.c`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/payload_dylib/xpc.c#L153-L155) generates a new `boot_uuid` via `uuid_generate(boot_uuid)`.

#### Odyssey (`n1z19/Odyssey`, `2939005c084eb55ad4a1abc802bdc8449407a478`), Taurine (`Odyssey-Team/Taurine`, `b4824a0893717fb221f1215db8e805816a2e1214`), & `libhooker-basebins` (`coolstar/libhooker-basebins`, `74ce951eca7213f29566321f65e4b0185b3b0ab2`)
- **Initial userspace reboot from app**: Both `Odyssey` (`bootstrapUtils.swift:44-66`, `electra.swift:345-361`) and `Taurine` (`bootstrapUtils.swift:44-69`, `electra.swift:320-360,646-664`) retain vnodes (`retainFile`), preflight `/sbin/launchd` & `/usr/libexec/keybagd`, inject `pspawn_payload.dylib` into `xpcproxy`, and spawn `/odyssey/launchjailbreak` or `/taurine/launchjailbreak`. Taurine adds `JAILBREAKD_COMMAND_EARLY_KRW_HANDOFF` (`0x42`) / `JAILBREAKD_COMMAND_EARLY_KRW_HANDOFF_STATUS` (`0x43`) MIG calls to `org.coolstar.jailbreakd` against `/var/run/launchd-handoff.pid`. Note: `launchjailbreak` and `jailbreakd` binaries are not open-sourced in those repos (**UNVERIFIED** internals).
- **Re-exec preservation in `launchd`**: [`pspawn_payload/pspawn_payload.c`](https://github.com/coolstar/libhooker-basebins/blob/74ce951eca7213f29566321f65e4b0185b3b0ab2/pspawn_payload/pspawn_payload.c#L236-L298) hooks `posix_spawn`/`posix_spawnp` via `fishhook`: when `current_process == PROCESS_LAUNCHD && strcmp(path, "/sbin/launchd") == 0`, it injects `PSPAWN_PAYLOAD_DYLIB` (`/usr/libexec/libhooker/pspawn_payload.dylib`) into `DYLD_INSERT_LIBRARIES` so PID 1 reloads `pspawn_payload` across userspace reboot.

#### unc0ver (`pwn20wndstuff/Undecimus`, `53ba03f796ef1ad0a1896f4488dbce31d9e5f377`), `ldrestart` (`ProcursusTeam/uikittools-ng`, `54d426775ef63b2c0863081fd13493c810cdec73`), & checkra1n
- **`ldrestart` is NOT a userspace reboot**: [`uikittools-ng/ldrestart.c`](https://github.com/ProcursusTeam/uikittools-ng/blob/54d426775ef63b2c0863081fd13493c810cdec73/ldrestart.c#L33-L140) calls `launchd` XPC subsystem `3` (`ROUTINE_LIST` `0x32f` then `ROUTINE_STOP` `0x32e`) to stop all running launchd jobs except `jailbreakd`, `com.apple.MobileFileIntegrity`, and `amfidebilitate`. **PID 1 `launchd` never re-execs**, and `usrctl_full()` / driver teardown do not run.
- **unc0ver**: [`Undecimus/source/jailbreak.m`](https://github.com/pwn20wndstuff/Undecimus/blob/53ba03f796ef1ad0a1896f4488dbce31d9e5f377/Undecimus/source/jailbreak.m#L1616-L1622) runs `launchctl unload /System/Library/LaunchDaemons/com.apple.backboardd.plist && ldrestart ; launchctl load /System/Library/LaunchDaemons/com.apple.backboardd.plist`.
- **checkra1n**: [`checkra1n/BugTracker/README.md`](https://github.com/checkra1n/BugTracker/blob/0b337ac74c43e6cfc94e2ab50383dfb248928897/README.md#L14) confirms checkra1n is closed-source; checkra1n's internal implementation of userspace reboot / `ldrestart` is **UNVERIFIED**.

### 3.2 What Survives vs. Resets Across a Userspace Reboot

| Subsystem / State | Behavior Across Userspace Reboot | Primary-Source Evidence |
| --- | --- | --- |
| **Kernel memory, text/data patches, PPL/TXM state, loaded trustcaches** | **Survives** (kernel does not reboot; only drivers via `kern.willuserspacereboot`, shm/sem caches, ATM, identity resolver, zone GC, and fast pmap pages reset in `usrctl_full`). On A12 `22H390`, **PPL (`PMAP_CS`) + `StaticTrustCache`** (no SPTM/TXM) persist across userspace reboot; on A13 iOS 27 (`n104`), TXM/SPTM + `RestoreTrustCache` persist. | `xnu`: [`kern_xxx.c#L232-L260`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_xxx.c#L232-L260), [`OSKext.cpp#L1697-L1721`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/libkern/c%2B%2B/OSKext.cpp#L1697-L1721). `Dopamine`: [`trustcache.c#L22-L88`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/libjailbreak/src/trustcache.c#L22-L88) & [`txm.c#L55-L79`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/libjailbreak/src/txm.c#L55-L79) + `boomerang.c` only preserve `launchd` exploit primitives, never reloading trustcaches or re-patching kernel; `palera1n` KPF only runs once in PongoOS (`pongo_helper.c`). |
| **Kernel personas (e.g., persona 99)** | **Survives** (global persona list refcount is only dropped by `kpersona_dealloc_syscall`; process adoption/exit only takes/drops a per-proc ref; `usrctl_full()` never clears personas). Note: on iOS 17.6+ (including `xnu-11417` on `22H390`), `spawn_validate_persona()` blocks non-root `POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE` to uid/gid 0 (`kern_exec.c:3398`; adapted in [`KernelBootPolicyResolver.swift#L33-L50`](../../Sources/Liter8Core/Resolvers/Kernel/KernelBootPolicyResolver.swift#L33-L50) for the iOS 18 / A12 release-tail codegen). | `xnu`: [`sys_persona.c#L188-L192`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/sys_persona.c#L188-L192), [`kern_persona.c#L324-L354`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_persona.c#L324-L354) & [`L705`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_persona.c#L705), [`kern_exit.c#L2818`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_exit.c#L2818), [`kern_exec.c#L3376-L3405`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_exec.c#L3376-L3405). `Dopamine`: [`common.c#L262-L377`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/systemhook/src/common/common.c#L262-L377). |
| **`/tmp` / `/private/var/tmp`** | **No kernel cleanup** (`usrctl_full` never unlinks `/tmp` or `/private/var/tmp`). Whether closed-source iOS `launchd` / `dirhelper` wipes `/tmp` or `/private/var/tmp` on userspace reboot is **UNVERIFIED** from Apple OSS. Indirectly: mounts survive (`palera1n` `prelaunchd.c:38` skips remounts on `-u`), and `Dopamine` (`main.m:113-122`) documents even `/var/mobile/Library/Preferences/*.volatile.plist` fail to auto-wipe across userspace reboots. Procursus shells also set `TMPDIR='/var/jb/tmp'` (`profile.d/profile:2`). | `xnu`: [`kern_xxx.c#L232-L260`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_xxx.c#L232-L260); `Dopamine`: [`main.m#L113-L122`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/launchdhook/src/main.m#L113-L122); `palera1n`: [`prelaunchd.c#L38`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/payload/loader/prelaunchd.c#L38); `Procursus`: [`profile#L2`](https://github.com/ProcursusTeam/Procursus/blob/b6185221bf1ce3dda8b4baeee61e75e3f7c7d399/build_misc/profile.d/profile#L2). |
| **`launchd` re-exec & cache closure** | PID 1 executes `/sbin/launchd` with `POSIX_SPAWN_SETEXEC` (`cloneproc(CLONEPROC_EXEC)`). Kernel does **not** automatically carry `DYLD_INSERT_LIBRARIES` unless passed in `envp`/`environ`, whereas Mach-O `LC_LOAD_WEAK_DYLIB` on `/sbin/launchd` itself is reloaded by `dyld` from the binary header. Closed-source `launchd` cache re-parsing (`/System/Library/xpc/launchd.plist` loading `com.jbboot`/Dropbear) on userspace reboot is **UNVERIFIED** in Apple OSS, though Dopamine `daemon_hook.m:38-75` proves `launchd` re-queries `"LaunchDaemons"` and `"Paths"` on every `launchd` start. | `xnu`: [`kern_exec.c#L4189`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_exec.c#L4189). `Dopamine`: [`spawn_hook.c#L75-L124`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/launchdhook/src/spawn_hook.c#L75-L124), [`daemon_hook.m#L38-L60`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/launchdhook/src/daemon_hook.m#L38-L60). `palera1n`: [`daemon.c#L61-L94`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/payload_dylib/daemon.c#L61-L94). |
| **`kern.bootsessionuuid`** | **Does NOT change!** Generated once during `IOPMrootDomain::start()` into static `bootsessionuuid_string`, exported read-only (`CTLFLAG_RD`), and never updated by `usrctl_full()` or anywhere else in `IOPMrootDomain.cpp`. For comparison, Dopamine generates `LAUNCHD_UUID` and palera1n generates `boot_uuid` per `launchd` instance. | `xnu`: [`IOPMrootDomain.cpp#L547`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IOPMrootDomain.cpp#L547), [`L1790`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IOPMrootDomain.cpp#L1790), [`L4164-L4175`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/iokit/Kernel/IOPMrootDomain.cpp#L4164-L4175); [`kern_sysctl.c#L2921-L2923`](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/kern/kern_sysctl.c#L2921-L2923). `Dopamine`: [`main.m#L194`](https://github.com/opa334/Dopamine/blob/5b1d2c1c3bf54dd8e3641d29c60cd3a0c13cde88/BaseBin/launchdhook/src/main.m#L194). `palera1n`: [`xpc.c#L154`](https://github.com/palera1n/jbinit/blob/df653b8a4cc30cdc3bcec65d4aff0ed7b598da22/src/payload_dylib/xpc.c#L154). |

---

## 4. Procursus Rootless Shebang Convention & `sudo` Executing `/usr/local/bin/...`

### 4.1 `#!/bin/sh` vs `#!/var/jb/bin/sh` in Procursus Rootless

Procursus mixes `#!/bin/sh` (e.g., [`build_misc/dropbear/dropbear-wrapper`](https://github.com/ProcursusTeam/Procursus/blob/b6185221bf1ce3dda8b4baeee61e75e3f7c7d399/build_misc/dropbear/dropbear-wrapper#L1)) and `#!@MEMO_PREFIX@/bin/sh` (expanding to `#!/var/jb/bin/sh`, e.g., [`build_misc/openssh/sshd-keygen-wrapper`](https://github.com/ProcursusTeam/Procursus/blob/b6185221bf1ce3dda8b4baeee61e75e3f7c7d399/build_misc/openssh/sshd-keygen-wrapper#L1) and [`build_misc/prep_bootstrap.sh`](https://github.com/ProcursusTeam/Procursus/blob/b6185221bf1ce3dda8b4baeee61e75e3f7c7d399/build_misc/prep_bootstrap.sh#L1)):
- **Why `#!/bin/sh` resolves to `/var/jb/bin/sh` from Procursus callers**:
  - [`Procursus/Makefile`](https://github.com/ProcursusTeam/Procursus/blob/b6185221bf1ce3dda8b4baeee61e75e3f7c7d399/Makefile#L1567-L1570) prepends `#include <libiosexec.h>` to `<unistd.h>`, `<pwd.h>`, `<grp.h>`, and `<spawn.h>` for compiled Procursus packages.
  - [`makefiles/libiosexec.mk`](https://github.com/ProcursusTeam/Procursus/blob/b6185221bf1ce3dda8b4baeee61e75e3f7c7d399/makefiles/libiosexec.mk#L12-L33) compiles `libiosexec` (1.3.1) for `rootless` with:
    ```makefile
    13: LIBIOSEXEC_FLAGS   := SHEBANG_REDIRECT_PATH="$(MEMO_PREFIX)" \
    14: 		      LIBIOSEXEC_PREFIXED_ROOT=1
    ...
    32: 		DEFAULT_INTERPRETER="$(MEMO_PREFIX)/bin/sh" \
    ```
  - In `ProcursusTeam/libiosexec` (`d6962c1ae8433a5edb5a4ec53c9e294b8654c30c`), [`posix_spawn.c`](https://github.com/ProcursusTeam/libiosexec/blob/d6962c1ae8433a5edb5a4ec53c9e294b8654c30c/posix_spawn.c#L20-L42) (`ie_posix_spawn`) and [`execv.c`](https://github.com/ProcursusTeam/libiosexec/blob/d6962c1ae8433a5edb5a4ec53c9e294b8654c30c/execv.c#L26-L52) (`ie_execve`) bypass the kernel syscall whenever `LIBIOSEXEC_PREFIXED_ROOT == 1` and `is_shell_script(path)` is true, rewriting `argv` via [`get_new_argv.c`](https://github.com/ProcursusTeam/libiosexec/blob/d6962c1ae8433a5edb5a4ec53c9e294b8654c30c/get_new_argv.c#L85-L95):
    ```c
    85: #if LIBIOSEXEC_PREFIXED_ROOT
    86: 			char *interp = interpargv[0];
    87: 			if (strncmp(interp, "/noredirect", strlen("/noredirect")) == 0) {
    88: 				memmove(interp, interp + strlen("/noredirect"), (strlen(interp) + 1) - strlen("/noredirect"));
    89: 			} else if (strncmp(interp, "/bin", 4) == 0 || strncmp(interp, "/usr/bin", 8) == 0) {
    90: 				char *newinterp = calloc(strlen(interp) + strlen(SHEBANG_REDIRECT_PATH) + 1, 1);
    91: 				strcat(strcat(newinterp, SHEBANG_REDIRECT_PATH), interp);
    92: 				free(interp);
    93: 				interpargv[0] = newinterp;
    94: 			}
    95: #endif
    ```
  - **Key asymmetry**: `get_new_argv` redirects `#!/bin/sh` -> `/var/jb/bin/sh` (and passes `#!/var/jb/bin/sh` through unchanged). However, **non-`libiosexec` binaries** (stock Apple `launchd`, binaries built outside Procursus without `<libiosexec.h>`) hit XNU directly: `#!/bin/sh` executes Apple's minimal rootfs `/bin/sh` (not `/var/jb/bin/sh`), while direct `execve`/`posix_spawn` of scripts pointing into `/var/jb` without `libiosexec` depends on kernel/AMFI/dyld script-exec permissions (`EPERM` when blocked).

### 4.2 How `sudo` in Procursus Resolves and Executes `/usr/local/bin/...`

1. **Procursus shell `PATH`**: Both [`makefiles/dash.mk`](https://github.com/ProcursusTeam/Procursus/blob/b6185221bf1ce3dda8b4baeee61e75e3f7c7d399/makefiles/dash.mk#L16) and [`makefiles/profile.d.mk`](https://github.com/ProcursusTeam/Procursus/blob/b6185221bf1ce3dda8b4baeee61e75e3f7c7d399/makefiles/profile.d.mk#L18-L19) duplicate every prefix component with `$(MEMO_PREFIX)` (`/var/jb`), yielding `/usr/local/sbin:/var/jb/usr/local/sbin:/usr/local/bin:/var/jb/usr/local/bin:/usr/sbin:/var/jb/usr/sbin:/usr/bin:/var/jb/usr/bin:/sbin:/var/jb/sbin:/bin:/var/jb/bin...`.
2. **Procursus `sudo` configuration**:
   - [`makefiles/sudo.mk`](https://github.com/ProcursusTeam/Procursus/blob/b6185221bf1ce3dda8b4baeee61e75e3f7c7d399/makefiles/sudo.mk#L31-L59) builds `sudo` 1.9.15p5 against `openpam` and **`libiosexec`** (also rewriting internal `sudo_getpwent` etc. to `sudo_ie_*` at L20, with `<libiosexec.h>` prepended via `Makefile:1568`), **without** `--with-secure-path`.
   - [`build_patch/patch-sudoers.in.diff`](https://github.com/ProcursusTeam/Procursus/blob/b6185221bf1ce3dda8b4baeee61e75e3f7c7d399/build_patch/patch-sudoers.in.diff#L7-L19) enables `Defaults env_reset` and `env_keep` (without `PATH` and without `Defaults secure_path`).
   - [`build_misc/procursus.sudoers`](https://github.com/ProcursusTeam/Procursus/blob/b6185221bf1ce3dda8b4baeee61e75e3f7c7d399/build_misc/procursus.sudoers#L1-L2) permits `%mobile ALL=(ALL) ALL` and `%staff ALL=(ALL) ALL`.
3. **Upstream `sudo` (`sudo-project/sudo`, `SUDO_1_9_15p5`, `fc9369cb442c8c5f6612d1831294569f1db75028`) lookup vs. child `PATH` reset**:
   - **Lookup of the target command**: [`plugins/sudoers/sudoers.c`](https://github.com/sudo-project/sudo/blob/fc9369cb442c8c5f6612d1831294569f1db75028/plugins/sudoers/sudoers.c#L1086-L1108) (`set_cmnd_path`) uses `path = ctx->user.path` unless `def_secure_path` is set; then [`find_path.c`](https://github.com/sudo-project/sudo/blob/fc9369cb442c8c5f6612d1831294569f1db75028/plugins/sudoers/find_path.c#L106-L113) accepts explicit `/` paths (`sudo /usr/local/bin/tool`) directly or walks `ctx->user.path` (which includes `/usr/local/bin` from Procursus shells, or `/tmp/bin` via Dropbear!).
   - **Environment passed to the executed `/usr/local/bin/...` child**: In [`plugins/sudoers/env.c`](https://github.com/sudo-project/sudo/blob/fc9369cb442c8c5f6612d1831294569f1db75028/plugins/sudoers/env.c#L1099-L1100):
     ```c
     1099:     if (!ISSET(didvar, DID_PATH))
     1100: 	CHECK_SETENV2("PATH", _PATH_STDPATH, false, true);
     ```
     Because `Defaults env_reset` drops `PATH`, `env_keep` omits `PATH`, and `secure_path` is unset, `sudo` resets the **child's `PATH`** to `_PATH_STDPATH` (`"/usr/bin:/bin:/usr/sbin:/sbin"`, defined in [`sudo/pathnames.h.in#L52-L54`](https://github.com/sudo-project/sudo/blob/fc9369cb442c8c5f6612d1831294569f1db75028/pathnames.h.in#L52-L54) and [`Libc/include/paths.h#L67`](https://github.com/apple-oss-distributions/Libc/blob/71bbe350ab79eef58113991d817ccc6165061a64/include/paths.h#L67)). Thus `/usr/local/bin` and `/var/jb/usr/bin` are **stripped from the child's `$PATH`** unless `sudo -E` / `--preserve-env=PATH` is passed or the script sets its own `PATH`.
   - **Execution & `ENOEXEC` handling**: [`src/exec_common.c`](https://github.com/sudo-project/sudo/blob/fc9369cb442c8c5f6612d1831294569f1db75028/src/exec_common.c#L119-L134) (`sudo_execve`) calls `execve(path, argv, envp)` (which is `ie_execve` in Procursus builds due to `#include <libiosexec.h>`, rewriting `#!/bin/sh` -> `/var/jb/bin/sh`), and if `fd == -1 && errno == ENOEXEC`, falls back to `execve(_PATH_SUDO_BSHELL, {"sh", path, ...}, envp)`.

---

## Relevance to Liter8 (`iPhone11,6` / `d331pap`, A12 T8020, `22H390`)

Profile `iphone11,6-d331pap-22H390` (alongside `iphone11,4-d331ap-22H390`) is **`.experimental` in `DeviceWorkflowRegistry`; the maintainer reports `iPhone11,6` / `d331pap` on `22H390` as hardware-tested on `main` (erase restore, normal boot, reboot, and `--with-sep` live SEPOS/activation/iCloud), but no device-run record exists under `docs/runs/` yet and `iPhone11,4` / `d331ap` remains unconfirmed** ([`Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L963`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L919-L963)); the userspace-reboot path itself remains UNVERIFIED on that device ([`docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L10-L16`](../runs/IPHONE11_6_22H390_RUNBOOK.md#L10-L16), [`fixtures/22H390/README.md#L212`](../../fixtures/22H390/README.md#L212))**.

1. **Execution of `/usr/local/bin/l8reboot` on `22H390` (`xnu-11417`) without `kernel-codesign-invalid` relaxation:**
   - **Why `boot-jit` has no code-signing-invalid relaxation on `22H390`:** `ios18_7_12-22H390-d331` ([`Sources/Liter8Core/Profiles/FirmwareProfile.swift#L124-L164`](../../Sources/Liter8Core/Profiles/FirmwareProfile.swift#L124-L164)) registers **no** `kernel-codesign-invalid` variant, so [`KernelCodeSigningResolver.requiredRecords`](../../Sources/Liter8Core/Resolvers/Kernel/KernelCodeSigningResolver.swift#L30-L43) returns `[]`. On `22H390`, live `boot-jit` resolves 134 records (`boot-public` 131 + `KernelPPLRestrictedEntitlementsResolver` 2 + `kernel.exception-port.behavior-enforcement` 1 via the `thid_should_crash` tunable at [`KernelExceptionPortResolver.swift#L137-L172`](../../Sources/Liter8Core/Resolvers/Kernel/KernelExceptionPortResolver.swift#L137-L172); the pre-`a536a58` fixture `fixtures/22H390/d331pap/kernel-boot-jit-d331pap-22H390.json` and `IPHONE11_6_22H390_RUNBOOK.md#L133` still pin 132) and contains **zero** `kernel-ppl-allow-invalid`, `kernel-vm-fault-cs-bypass`, or `kernel-vm-map-protect` records ([`docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L131-L145`](../runs/IPHONE11_6_22H390_RUNBOOK.md#L131-L145), [`fixtures/22H390/README.md#L195-L209`](../../fixtures/22H390/README.md#L195-L209)). Any process that rewrites a signed executable page at runtime (such as ElleKit `MSHookFunction`) is expected to be killed with `CODESIGNING / Invalid page`.
   - **Can `/usr/local/bin/l8reboot` execute on `22H390` under PPL + `kernel-ppl-trust-cache` / `StaticTrustCache`?** **In principle YES — `/usr/local/bin/l8reboot` does not require `kernel-codesign-invalid` to launch or call `reboot3(RB2_USERREBOOT)`:**
     - `device/reboot/l8reboot.c` is a standalone C binary built universal (`arm64` + `arm64e`) with **no `__interpose`** (`device/reboot/build.sh:48-53`) and **zero runtime rewriting of signed executable pages** (it calls `uname`, `sysctlbyname`, `unlink`, and `reboot3(0x2000000000000000ULL)`).
     - It is ad-hoc signed (`flags=0x2(adhoc)`, identifier `com.liter8.l8reboot`, `device/reboot/build.sh:20-31`) with exactly two entitlements in [`device/reboot/l8reboot.entitlements#L5-L6`](../../device/reboot/l8reboot.entitlements#L5-L6): `com.apple.private.xpc.launchd.userspace-reboot` (`true`) and `platform-application` (`true`), with `get-task-allow` and `task_for_pid-allow` explicitly forbidden (`build.sh:39-46`).
     - Launching an unmodified ad-hoc System binary depends on trust-cache and restricted-entitlement approval, which `22H390`'s `boot-jit` plan supplies via: (a) `KernelAMFIResolver` (`kernel/restore`: `AMFIIsCDHashInTrustCache` -> 1, `mpo_proc_check_launch_constraints` `padSafe` `bti c` stub, `PE_i_can_has_debugger` -> 1, `developer_mode_state` -> 1), (b) `KernelPPLTrustCacheResolver` (`t8020-loaded-trust-cache-xnu11417-v1`, giving PPL trust level 8 = `PMAP_CS_IN_LOADED_TRUST_CACHE` on `xnu-11417`, [`KernelPPLTrustCacheResolver.swift#L102-L105,L201-L203`](../../Sources/Liter8Core/Resolvers/Kernel/KernelPPLTrustCacheResolver.swift#L102-L105)), (c) `KernelPPLRestrictedEntitlementsResolver` (`t8020-pmap-cs-devmode-xnu11417-v1`, bypassing `PMAP_CS` developer-mode restricted-entitlement checks, [`FirmwareProfile.swift#L149-L152`](../../Sources/Liter8Core/Profiles/FirmwareProfile.swift#L149-L152), [`KernelPPLTrustCacheResolver.swift#L231-L342`](../../Sources/Liter8Core/Resolvers/Kernel/KernelPPLTrustCacheResolver.swift#L231-L342)), and (d) `StaticTrustCache.img4` (`trst`) sent on normal boot (`normalBootUsesStaticTrustCache: true`, [`IPSWManifest.swift#L937`](../../Sources/Liter8Core/Firmware/IPSWManifest.swift#L937), vs. `RestoreTrustCache.img4` on `n104`).
     - **Important `lhook` interaction:** If `/var/jb/.lhook_enabled` is currently active when `l8reboot` spawns (and `l8reboot` is not listed in `/var/jb/etc/lhook.deny`), `lhook` inserts `TweakLoader.dylib` (ElleKit) during spawn, and any tweak attempting `MSHookFunction` inside `l8reboot` would trigger the missing `kernel-codesign-invalid` path (`CODESIGNING / Invalid page`). Running with `lhook_session=off` (or `l8reboot` in `/var/jb/etc/lhook.deny`) avoids page rewriting.
   - **What remains UNVERIFIED for `/usr/local/bin/l8reboot` on `22H390`:** (a) No `d331pap` / `d331ap` device has completed a normal boot yet, so launching *any* ad-hoc `/usr/local/bin/*` helper under `22H390` PPL + `kernel-ppl-trust-cache` + `StaticTrustCache` is **UNVERIFIED** on hardware; (b) whether `22H390` `PMAP_CS` or `AMFI` enforces any additional gate on `platform-application` or `com.apple.private.xpc.launchd.userspace-reboot` for an ad-hoc System binary is **UNVERIFIED**; (c) whether iOS 18.7.12 `/sbin/launchd` (patched via `--reclaim-metadata`) accepts `reboot3(RB2_USERREBOOT)` from `l8reboot` is **UNVERIFIED**; (d) whether `lhook` / `TweakLoader.dylib` survives without `kernel-codesign-invalid` is **UNVERIFIED** (expected to die with `CODESIGNING / Invalid page`).
   - **Smallest discriminating test:** On a normally booted, finalized `iPhone11,6` (`d331pap`, `22H390`) with `/var/jb/.lhook_autoenable` moved aside (`lhook_session=off`) over SSH, run `/usr/local/bin/l8reboot status` and confirm exit `0` + `JAILBROKEN` (discriminates PPL + `kernel-ppl-trust-cache` + `StaticTrustCache` + AMFI execution acceptance vs. `SIGKILL`/`OS_REASON_EXEC`/`CODESIGNING`). Next, run `/usr/local/bin/l8reboot` as root and observe whether `reboot3(0x2000000000000000ULL)` re-execs PID 1 or fails with `rc != 0` / `EPERM` (if `EPERM`, rebuild once without `platform-application` per [`docs/runs/UNTETHERED_RUNBOOK.md#L264-L278`](../runs/UNTETHERED_RUNBOOK.md#L264-L278)). Separately, run `MSHookFunction` on one instruction in a trivial test process after `finalize` (`IPHONE11_6_22H390_RUNBOOK.md#L142-L145`) to confirm the `kernel-codesign-invalid` gap.

2. **`22H390` `/sbin/launchd` (`--reclaim-metadata`), `lhook_session.h`, and `lhook` survival across PID 1 re-exec:**
   - Unlike iOS 27 `n104` (which has 48 bytes of load-command slack), `22H390` `/sbin/launchd` (`e2323c09…`) has only **16 bytes** of slack, so provisioning must run [`device/launchdhook/patch_launchd.py#L40-L49`](../../device/launchdhook/patch_launchd.py#L40-L49) with `--reclaim-metadata` (`device/fetch_payloads.sh#L316-L324`, `device/sshrd_provision.sh#L2606-L2614`), dropping `LC_FUNCTION_STARTS` and `LC_DATA_IN_CODE` before `resign_pagehashes.py`. Because `/usr/lib/lhook` is weak-loaded via Mach-O header, `dyld` reloads `lhook` automatically across `POSIX_SPAWN_SETEXEC` without needing `DYLD_INSERT_LIBRARIES` in `launchd`'s `environ` (unlike Dopamine/palera1n). However, the `--reclaim-metadata` launchd shape is tested only on a synthetic Mach-O (`IPHONE11_6_22H390_RUNBOOK.md#L113-L122`), and `lhook`'s SpringBoard `dlopen` behavior (`device/launchdhook/lhook.c#L486-L495`, `24B5099f`), `GSSCred` crash (`lhook.c#L105-L107`, `24B5110a`), and `iconservicesagent` observation (`lhook.c#L124-L126`) were **measured on n104, UNVERIFIED on d331**.
   - `lhook_session.h` and `lhookctl.c` store `sysctlbyname("kern.bootsessionuuid", ...)` in `/var/jb/.lhook_enabled` (`device/launchdhook/lhook_session.h#L16-L34`). Because `IOPMrootDomain::start()` sets `kern.bootsessionuuid` once at cold boot and `usrctl_full()` never updates it, `l8reboot` explicitly `unlink`s `/var/jb/.lhook_enabled` before calling `reboot3(RB2_USERREBOOT)` ([`device/reboot/l8reboot.c#L82-L96`](../../device/reboot/l8reboot.c#L82-L96)) so early userspace-reboot spawns do not load `TweakLoader.dylib` prematurely before `l8boot`'s 20-second post-SpringBoard settle gate ([`device/boothelper/l8boot.c#L66,L199-L225`](../../device/boothelper/l8boot.c#L66) — runtime timing **measured on n104, UNVERIFIED on d331**).

3. **Persona 99, `/tmp` links, `com.jbboot`, `watchdogd`, and `jbboot.sh` on `22H390`:**
   - `persona 99` (`device/spawnprobe/personaalloc.c`) **survives** userspace reboot in XNU's global persona list; `jbboot.sh` / `personaalloc` re-running on `com.jbboot` startup (`device/add_jbboot.py` puts `RunAtLoad: True`, `KeepAlive: {"SuccessfulExit": False}` in `/System/Library/xpc/launchd.plist`) must tolerate `persona 99` already existing (**measured on n104 for initial boot, UNVERIFIED on d331**).
   - `l8boot.c#L12-L19` states `"/tmp is wiped at every boot"` and links `/private/var/tmp/bin -> /var/jb/usr/bin` and `/private/var/tmp/usr/bin -> /var/jb/usr/sbin`; since XNU `usrctl_full()` does not wipe `/tmp`, `l8boot` displaces stale entries on re-run (**measured on n104 for cold boot, UNVERIFIED on d331**).
   - `device/boot/jbboot.sh#L13-L18` lists the System-volume `/bin` (`cat df ls ps sh`) and `/usr/bin` (29 entries) inventory verified on `24A5390f` — **measured on n104, UNVERIFIED on d331** (the `22H390` System volume binary inventory has not been runtime-exercised on hardware).
   - `device/patch_watchdogd_job.py#L50-L53` adapts the `watchdogd` `launchd.plist` patch for `22H390` (making `"com.apple.unblock"` optional); the underlying `watchdogd` crash loop and `IOWatchdog` failure were **measured on n104 (`24A446`), UNVERIFIED on d331** (`docs/runs/IOS_27_24A446_PAIRING_AND_WATCHDOG.md#L16-L57`).

4. **Procursus rootless wrappers, `sudo`, `launchctl`, and `E07`:**
   - Liter8's `device/boot/jbboot.sh` (`/bin/sh /usr/local/bin/jbboot.sh`), `device/install_bootstrap.sh`, and `device/reboot/l8reboot-wrapper.sh` (`/var/jb/usr/bin/l8reboot`, installed by `device/finalize.sh#L562-L608`) follow Procursus/stock exec asymmetry: stock callers have no `libiosexec`, while Procursus `sudo /var/jb/usr/bin/l8reboot` runs `ie_execve` (`#!/bin/sh` -> `/var/jb/bin/sh`) and resets child `PATH` to `_PATH_STDPATH` (`/usr/bin:/bin:/usr/sbin:/sbin`) (`sudo/env.c:1099-1100`).
   - `device/launchctl/README.md#L56-L66` (`_launch_active_user_switch` removal & `24A435` subcommand tests) and [`docs/aks-research/E07-passcode-milestone-recon.md#L170-L173`](../aks-research/E07-passcode-milestone-recon.md#L170-L173) (`launchctl reboot userspace` leaving the phone black and USB-dead) were **measured on n104, UNVERIFIED on d331** (and Procursus `launchctl` built against iOS 17.5 SDK vs. `22H390` `libxpc` has not been tested on `d331`).

---

## Gaps

- **No `d331pap` / `d331ap` (`iPhone11,6` / `iPhone11,4`, `22H390`) device has booted yet (`docs/runs/IPHONE11_6_22H390_RUNBOOK.md#L10,L85-L145`, `fixtures/22H390/README.md#L212`):**
  1. **SEP shim on A12 (`kernel-sep` / `kernel-sep-silence`):** 29 / 7 records on `xnu-11417` (`_didTimeout` and PRNG-reseed absent), unverified on A12 hardware.
  2. **Valeria `tbz #0` predicate (`kernel-valeria`, `_state=0x48`):** never evaluated against a live `IOUSBDeviceInterface` client; selector-8 dispatch trace unclosed (`IPHONE11_4_IOS18_PORT_DESIGN.md#L186`).
  3. **IM4P compression flag & restore/iBEC chain:** `preservesIM4PCompression: true` (`IPSWManifest.swift#L936`) vs. earlier `IPHONE11_6_22H390_RUNBOOK.md#L106-L112` note, plus `RestoreKernelCache` erase-restore failure (`IPHONE11_4_IOS18_PORT_DESIGN.md#L180-L185`).
  4. **Launchd `--reclaim-metadata` load-command shape:** exercised only on a synthetic Mach-O (`Tests/launchd-patch-tests.py`, `IPHONE11_6_22H390_RUNBOOK.md#L113-L122`).
  5. **Summit OLED display-init path:** empty `bootPlan` arrays (`IPSWManifest.swift#L934-L935`); dark-panel risk (`IPHONE11_6_22H390_RUNBOOK.md#L123-L130`).
  6. **Missing code-signing relaxation in `boot-jit` (`kernel-codesign-invalid` absent):** runtime code-page rewriting (`MSHookFunction` / ElleKit) expected to die with `CODESIGNING / Invalid page`; ad-hoc `/usr/local/bin/l8reboot` launch/execution under PPL + `kernel-ppl-trust-cache` + `StaticTrustCache` + `kernel-ppl-restricted-entitlements` and iOS 18.7.12 `launchd` `reboot3` acceptance are **UNVERIFIED**.
- **n104-measured runtime behaviors UNVERIFIED on d331 (`measured on n104, UNVERIFIED on d331`):**
  - `E07` `launchctl reboot userspace` black-screen/USB-dead failure (`E07-passcode-milestone-recon.md#L170-L173`).
  - `jbboot.sh` System `/bin` inventory (`device/boot/jbboot.sh#L13-L18`), `l8boot`/`lhook` behavior (`lhook.c#L486-L495`, `#L105-L107`, `#L124-L126`), `personaalloc` / `persona 99`, `l8pair`/`l8coreauth`/`l8remotepairing`/`l8wifi`/`sbextissue`/`pfwatch`/`ddiwatch`, `watchdogd` mitigation, and `device/launchctl/README.md` subcommands (`24A435`).
- **Closed-source Apple `launchd` and `libxpc` internals on `22H390` (UNVERIFIED):** Exact internal XPC framing of `reboot3()`, exact `liblaunch`/`<reboot2.h>` literal definitions for `RB2_USERREBOOT` and `RB3_USERREBOOT_PURPOSE*`, exact timing/arguments of `launchd`'s `usrctl(0)` call, iOS 18.7.12 `/System/Library/xpc/launchd.plist` reload rules across `POSIX_SPAWN_SETEXEC`, `kern.bootsessionuuid` constancy on `xnu-11417`, and whether Apple `dirhelper`/`launchd` cleans `/tmp` or `/private/var/tmp` during userspace reboot.
- **Closed-source jailbreak components (UNVERIFIED):** `checkra1n` binary/internal `ldrestart` & userspace-reboot implementation (`checkra1n/BugTracker` hosts no source), and `Odyssey`/`Taurine` `launchjailbreak` & `jailbreakd` binary internals.
- **iOS 18.7.12 (`22H390`) userspace reboot side effects (UNVERIFIED):** Whether `com.apple.mtmergeprops.plist`, `NanoRegistry.*.volatile.plist`, or `/System/Developer` unmount quirks observed in Dopamine/palera1n on iOS 15–17 also affect `iPhone11,6` (`22H390`) under Liter8.
