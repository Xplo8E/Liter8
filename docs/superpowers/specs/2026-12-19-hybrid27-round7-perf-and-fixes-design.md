# Hybrid iOS 27 (24B156 on 22H390) Round 7 — Boot Persistence, Performance & Full-System Fixes Design

- **Date:** 2026-12-19
- **Target:** iPhone XS Max (`iPhone11,6` / `d331pap`, A12 `T8020`) running hybrid iOS 27.2.1 (`24B156` userland on `22H390` iOS 18.7.12 kernel/SEP)
- **Primary Research Evidence:** `docs/research/2026-12-19-hybrid27-round7-{boot-persistence,performance,gap-inventory,media-hw,comms-services,kernel-audit,ane-espresso-arkit,photos-hidden-auth,proactive-audit,sileo-irisin-apps-quit,su-auth-fix}.md`

## 1. Boot Persistence / Semi-Untethered Analysis & Decision

### Approaches Considered
1. **Write patched kernelcache to Preboot/disk for stock cold boot:** **Cryptographically impossible** on production A12 (`T8020`). SecureROM → LLB → `iBoot-11881.140.96` enforce Image4 (`IMG4`/`IM4M`/`DGST`/`BNCH` with `0x8A3` entanglement). Even if stock `22H390` kernel booted, `/` holds the `24B156` transplanted rootfs and Preboot Cryptexes hold the `24B156` DSC, which require `boot-hybrid-sep`'s 2,051 kernel patches.
2. **True semi-untethered (boot stock `22H390` kernel → runtime kernel/PPL exploit → userspace pivot):** **Blocked by missing primitive** — no public kernel R/W + PPL bypass exists for iOS `18.7.12` (`22H390`), and it would additionally require keeping an untouched SSV `22H390` root volume + bypassing KTRR/CTRR without static text patches.
3. **Harden & verify semi-tethered userspace reboot (`l8reboot` + `pfwatch` + `l8rebootui`) [CHOSEN]:** Keeps the active patched kernel, trustcaches, and PPL state across full userspace restarts without Mac or RP2350. Fix concrete bugs found in Round 7: `sshrd_hybrid_transplant.sh` missing `l8reboot.sha256` pin write, `l8reboot.c` not restoring `.lhook_enabled` when `reboot3()` fails, and `device_userspace_reboot.py` robustness checks.

## 2. Performance Optimizations (Zero Workarounds)

1. **`lhook.c` hot path & `kDefaultDeny` merge:**
   - Merge `etc/lhook.deny` additively with `kDefaultDeny` (and put `GSSCred` in `kHardDeny`) — eliminates the 25× `GSSCred` `SIGTRAP` crash loop and stops exposing `fairplayd.H2`/`usbmuxd`/`syslogd`/`diskarbitrationd`/`logd_helper`.
   - Cache `l8_jbroot_discover_secondary()` (eliminates 128-entry `Shared/AppGroup` `opendir`/`readdir` scan on every spawn), cache `etc/lhook.deny` by `(st_mtime, st_ino)`, cache `dlsym("sandbox_extension_issue_file")`, deduplicate per-spawn marker `stat()` calls, and demote routine ElleKit load logging from `os_log_error`.
2. **Event-driven daemon watches (`pfwatch.m`, `ddiwatch.c`):**
   - Replace `pfwatch`'s 10 Hz timer + 1 Hz full `proc_listpids`/`proc_pidpath` scan (`~1.08M` syscalls/hr, `36k` wakeups/hr) with `DISPATCH_SOURCE_TYPE_VNODE` / event-driven polling + adaptive backoff.
   - Replace `ddiwatch`'s forever 4 Hz polling (`14.4k` wakeups/hr) with event-driven / post-registration idle wait.
3. **Interposer & hook caching (`l8hybrid27.c`, `l8roothidehooks.m`):**
   - Cache `jbroot` / marker checks in `l8hybrid27.c` instead of scanning `Bundle/Application` per fallback.
   - Cache `l8_jbroot_from_dso()` / `dladdr()` in `l8roothidehooks.m` once instead of per hooked `SpringBoard`/`lsd` call.
4. **Kernel hot-path efficiency:**
   - Guard `IOSurfaceTransaction` `IOSurface::free()` hook with a lock-free active-entry counter fast-path before taking global `IOLock` + O(384) scan.
   - Add sorted-table `b.hi L_deny` early-out in `KernelHybridPrivGrantResolver`.

## 3. Full-System Bug Fixes (Root-Cause, Owning Layer)

1. **`coreauthd` XPC crash & `Photos` Hidden / Recently Deleted auth (`device/localauthfix/`):**
   - Fix `l8_acmdaemon.m` returning `NSData *` instead of non-`NSSecureCoding` `LACSecureData` to `credentialOfType:originator:reply:` (eliminates `coreauthd` `SIGABRT`).
   - Hook `ContextPluginACM -evaluatePolicy:options:uiDelegate:request:reply:` and `LACPasscodeHelper -verifyPasscode:` / `-passcodeType` / `-passcodeScreenStyleWithPolicy:options:darkInterface:` inside `coreauthd` (do NOT broaden `l8localauth.plist` to `Photos`).
2. **Kernel resolver correctness (`Sources/Liter8Core/Resolvers/`):**
   - Fix `KernelHybridIOSurfaceTransactionResolver` `sel[58]` unchecked `copyout` return value (prevents Mach send-right leak on invalid `userBuf`).
   - Add `bank[0]` mirroring to `KernelHybridBatteryPackResolver` (eliminates `powerd` `_readPackAndBankBatteryData: bank[0] not found` errors).
   - Wire `hybrid-mach-msg` into CLI `Support.swift` / `PatchCommands.swift`.
3. **Provisioning, `finalize.sh`, and RootHide/Irisin reliability:**
   - Fix `device/finalize.sh` `root_pw_probe` quoting bug (line 532) and verify `pwd.db`/`spwd.db` freshness before returning `OK:already-unlocked`.
   - Fix `device/sshrd_hybrid_transplant.sh` to write `/mnt2/root/.liter8/l8reboot.sha256` and ensure `.liter8-hybrid27-trace` is disarmed on normal provision.
   - Fix `.19` subcache permissions (`0755`) and remove dead `include_virtualaudio_fix` parameter in `scripts/hybrid_rootfs.py`.
   - Ensure Irisin-installed apps/tweaks in RootHide mode receive `@loader_path/.jbroot` symlinks and ad-hoc signing cleanly.

## 4. Non-Goals / Hardware-Blocked Items (Explicitly Documented, Not Faked)
- Stock cold-booting an unsigned/patched kernel on production A12 SecureROM.
- Hardware SEP passcode / APFS Content Protection on unencrypted `/private/var`.
- Baseband-internal cellular data (`docs/CELLULAR_DATA_BLOCKER.md`).
- Full `AppleH11ANEInterface` IOUserClient `8.600.6 -> 10.102.4` struct translation (requires dedicated multi-selector kernel ABI design; documented in `2026-12-19-hybrid27-round7-ane-espresso-arkit.md`).
