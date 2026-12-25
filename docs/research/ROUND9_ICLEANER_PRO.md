# iCleaner Pro Round 9: premise re-check (no confirmed crash)

**Scope:** `com.exile90.icleanerpro 7.10.0` / `com.ivanobilenchi.icleaner` on the hybrid userland (24B156 userland over the 22H390 T8020 kernel) with the RootHide `.jbroot` overlay. Read-only SSH (`tools/sshdev`), no code changes. HEAD `289f2d7`.

**Question:** is the Round 8 root cause ([`ROUND8_ICLEANER.md`](ROUND8_ICLEANER.md), "setuid platform binary traps on invalid pages, fault in `__BKSHIDEvent__BUNDLE_IDENTIFIER_FOR_CURRENT_PROCESS_IS_NIL__`") actually what happens when iCleaner Pro launches from the Home Screen?

**Answer: no, not with the evidence available.** Re-checking the same facts with the same read-only access contradicts two load-bearing claims of Round 8. The `.ips` it relies on belongs to a hand-placed copy in `usr/bin`, and its trap is a BackBoardServices nil-bundle-id assertion, not a code-signing kill. The real app process does not crash: it stays alive as a background process and is later reclaimed by jetsam. The launch failure is therefore a hang (or a clean `exit(1)`), not a proven `CODESIGNING / Invalid Page` crash.

## 1. Facts observed this round (live, read-only)

| Observation | Command / source | Result |
| --- | --- | --- |
| Device identity | `sysctl hw.model hw.machine hw.product hw.target kern.osversion kern.osproductversion` | `D331pAP`, `iPhone11,6`, `T8020`, kernel `24.6.0 ... PATCHED_ARM64_T8020`, userland `27.2.1 (24B156)` |
| Active launchd job | `launchctl list`, `launchctl procinfo 7137` | `UIKitApplication:com.ivanobilenchi.icleaner[8b98][rb-legacy]`, pid 7137, `uid=501 svuid=501 ruid=501` |
| Process lifetime | `launchd.log` lines 1351-1416, 7909-8056 | spawned `09:44:50.528`, exited `10:08:27.559` with `JETSAM_REASON_MEMORY_LONGIDLE_EXIT`, ran `1,417,081 ms` |
| Process status | `ps -o pid,stat,user -p 7137` | `?s` (sleeping), not `T` (stopped). `launchctl procinfo` prints `status = stopped` for pid 1 as well, so that field is not proof of suspension |
| Earlier runs | `launchd.log.1` | `[6451]` `exited due to exit(1)` after `2,175,235 ms`; `[7047]` `exited due to exit(1)` after `56 ms` |
| Crash reports | `DiagnosticReports`, `Retired`, `launchd.log*` | none for iCleaner/the app process. The only iCleaner-related report is `zt_ic_suid-2026-12-20-165610.ips` |
| Codesigning | `ldid -h` on `/Applications/iCleaner.app/iCleaner` | `Identifier=iCleaner`, `flags=0x0(none)`, `hashes=560+7`, `TeamIdentifier=not set` |
| File state | `ls -la` | `-rwsr-sr-x root:wheel` (`06755`); size changed from `2,312,096` to `2,323,536` at `10:20:43` during this round |
| Executables in the bundle | `find /Applications/iCleaner.app -maxdepth 1 -type f -perm -u+x` | only `iCleaner`. `Info.plist` is present with `CFBundleIdentifier=com.ivanobilenchi.icleaner` |

No iCleaner `.ips` exists for the app process, and `launchd.log` records no signal, no `exit reason`, and no crash for it. For comparison, the iOS 26/27 processes that really are killed for invalid pages appear in the same directory as `EXC_BAD_ACCESS` / `SIGKILL` / `KERN_PROTECTION_FAILURE` with `"termination": {"namespace":"CODESIGNING","indicator":"Invalid Page"}` (`Preferences`, `locationd` on 24B156; `prod`, `test_exec_r` on 22H390). Nothing of that shape exists for iCleaner.

## 2. What `zt_ic_suid-2026-12-20-165610.ips` actually proves

Parsed from the report itself:

- `procPath` is `/private/var/containers/Bundle/Application/.jbroot-<id>/usr/bin/zt_ic_suid`, `parentProc` is `sh`, coalition `com.dropbear`. It is not `iCleaner.app`.
- Every loaded image except image 0 is a system library (`UIKitCore`, `BackBoardServices`, `RunningBoardServices`, `BaseBoard`, ...). `iCleaner.app`'s own frameworks (`WebKit`, `StoreKit`, `AudioToolbox`, ...) are not loaded, so the copy was an `iCleaner` executable with no `iCleaner.app` around it.
- The faulting thread is `com.apple.uikit.eventfetch`: `__BKSHIDEvent__BUNDLE_IDENTIFIER_FOR_CURRENT_PROCESS_IS_NIL__` <- `__getHIDEventSystemClient_block_invoke` <- `BKSHIDEventRegisterEventCallbackOnQueue`. The exception is `EXC_BREAKPOINT` with `esr = (Breakpoint) brk 0`, which is a deliberate assertion, and `far = 0`.
- `CFBundleGetMainBundle().bundleIdentifier` is nil when the executable has no adjacent `Info.plist`/bundle. A copy at `usr/bin/zt_ic_suid` has none (`/usr/bin/Info.plist` does not exist), so this trap is expected for that copy whether or not it is setuid.

The same report is also the only source of the `codeSigningFlags 570434305` (`0x22002301`) / `validationCategory 1` / `trustLevel 8` numbers used in Round 8 §1.2. Those numbers describe the copy, and they are consistent with ordinary platform-binary runtime flags (`CS_HARD|CS_KILL|CS_RESTRICT|CS_REQUIRE_LV|CS_PLATFORM_BINARY` = `0x22000300` plus the runtime/exec bits), not with a distinctive fault state.

## 3. Where Round 8 goes wrong

1. **"The process is created ... and then traps on first executable-page access".** It is created and keeps running. It lived 23 minutes and was reclaimed by jetsam as a background app (`spawn role = darwin bg`, `jetsamproperties category = system app`, `LONGIDLE_EXIT`). No trap was recorded for the app.
2. **`status = stopped` read as "suspended at the fault".** `launchctl procinfo` prints `status = stopped` for `/sbin/launchd` (pid 1) too, while `ps` shows `?s+`. The field does not mean "stopped at a breakpoint".
3. **The BKS assertion attributed to page validation.** The symbol literally names a nil bundle identifier. It is a UIKit bring-up assertion about bundle identity, and it fired in a copy that had no bundle. Nothing in the report shows a rejected page.
4. **"Same `CODESIGNING / Invalid Page` class as the A12 PPL limit".** Real invalid-page kills are kernel `SIGKILL` (`EXC_BAD_ACCESS`, `KERN_PROTECTION_FAILURE`), as in the reports listed in §1. The `zt_ic_suid` report is a user-space `SIGTRAP`.
5. **Round 8 was written against a different device identity.** `ROUND8_ICLEANER.md` says `iPhone 12,1`, `n104ap`, T8030, A13 TXM. The live device is `iPhone11,6` (`D331pAP`, T8020) on the 22H390 kernel, the profile in [`HybridWorkflowProfile.swift`](../../Sources/Liter8Core/Firmware/HybridWorkflowProfile.swift) (`iphone11,6-d331pap-22H390+24B156`, `.experimental`). A13 TXM policy does not apply to this box.

## 4. What does survive from Round 8

These are verified independently and stay true:

- `iCleaner` is `06755` (the package `postinst` does `chmod 6755`), and it is ad-hoc signed with `flags=0x0` and **no CMS**: `codesign -dvvv` on a host copy prints `no signature`, `Info.plist=not bound`, `Sealed Resources=none`, `TeamIdentifier=not set`. Its entitlements (`platform-application`, `no-sandbox`, `no-container`, ...) are present in the binary and are honoured by launchd (visible in `procinfo`).
- A setuid `exec` scrubs `DYLD_*` (`exec_handle_sugid`), so `iCleanerProCrack.dylib` (filter `com.ivanobilenchi.icleaner`) can never be injected, and [`lhook.c:1382-1383`](../../device/launchdhook/lhook.c) denies `S_ISUID|S_ISGID` targets anyway. The `iCleaner.roothidepatch -> AutoPatches.dylib` links are likewise unreachable.
- The package dependency `firmware (>= 100)` (`/usr/libexec/firmware`) is a jailbreak helper the app looks for (`/usr/lib/libjailbreak.dylib`, `jailbreakd.pid`, `Failed to gain root privileges, aborting...` are in its strings). Neither `libjailbreak.dylib` nor `jailbreakd` exists on this device, so a clean `exit(1)` from that check is a plausible explanation for the `exit(1)` runs, but not for the 23-minute hangs.

## 5. Setuid GUI apps on this stack

| Binary | Mode | CodeDirectory | Runs? |
| --- | --- | --- | --- |
| `/Applications/Sileo.app/giveMeRoot` | `04755` | `flags=0x2(adhoc)` | not exercised in this round |
| `/Applications/iCleaner.app/iCleaner` | `06755` | `flags=0x0(none)` | process created, no UI, reclaimed after minutes |
| `/usr/bin/su`, `sudo`, `passwd`, `login`, `...`, `/usr/sbin/shshd` | setuid present | `su` is `flags=0x2(adhoc)` | every exec from the SSH shell fails `ENOENT` |
| `/Applications/Patcher.app/Patcher` | `0755` | `flags=0x0(none)` | launches (non-setuid) |

Two facts matter for the long-term design:

1. `flags=0x2` alone does not make a setuid exec work in this environment: `su` has it and still cannot exec, because the overlaid root has no `/usr/lib/dyld` (`ls /usr/lib/dyld` -> not found; `/rootfs/usr/lib/dyld` exists). The same gap explains why shell tools such as `md5`, `strings` and `dash` are absent while `ldid`, `sha256sum`, `md5sum` are not. iP1/launchd resolve these paths through the cryptex, as the `usedImages` entry `/usr/lib/dyld` in the `zt_ic_suid` report shows, but ordinary forked processes from this shell do not. Round 8 §6 already noticed this inconsistency. It is not explained yet, and it blocks any clean setuid experiment from a shell.
2. `tweaksign` deliberately does not touch `Applications/`. Its documented scope is `usr/lib/TweakInject`, `usr/lib/ellekit`, `libellekit.dylib`, `roothidepatch.dylib`, `DynamicPatches` and `Library/PreferenceBundles` ([`tweaksign.sh`](../../device/tweaksign/tweaksign.sh), [`ROOTHIDE_MODE.md`](../ROOTHIDE_MODE.md) §"`@loader_path/.jbroot` symlinks and `tweaksign`"). Nothing re-signs iCleaner today, and the file also changes under us (size changed at `10:20:43`), so its signature state is not stable evidence.

I could not determine from this box how RootHide/TrollStore/Dopamine/Procursus themselves sign setuid GUI apps on a PPL device beyond what is installed here: the one setuid GUI helper present is `giveMeRoot` with `flags=0x2`, and the only `flags=0x0` setuid binary is iCleaner. Procursus `su` here is `flags=0x2`. No live setuid process was running to compare against.

## 6. Long-term fix, designed without weakening `lhook.c:1382-1383`

The guard stays: a setuid target cannot receive injected dylibs, and `exec_handle_sugid` scrubs `DYLD_*` anyway. The fix has to work on the app itself, in order:

1. **Fix the hybrid-root dylinker/`/usr/lib` gap first.** Until a forked process can exec a setuid binary at all (today even `su` fails `ENOENT`), no signing change can be tested. This belongs to the hybrid userland overlay work, not to iCleaner. Evidence to gather: which path launchd/iP1 use for `/usr/lib/dyld` versus what `stat` sees from a shell, and whether `/rootfs` is the correct view for a non-platform process.
2. **Do not hang the UI first.** Relaunch once with operator authorization and trace the live process (`ps -M` is empty on this kernel, but `taskinfo <pid>`, `spindump <pid>`, or `fs_usage` are installed) to decide whether it blocks in a BackBoardServices/RunningBoardServices handshake or dies on an invalid page. Without that, any signing change is a shot in the dark, which is exactly what Round 8's option 1 was.
3. **Then re-sign the app executable, keeping `06755`.** Use the existing `tweaksign` machinery (`ldid -S<ents.xml> -Cadhoc -I<ident>`, verify mode after `mv`) on `Applications/iCleaner.app/iCleaner` only, preserving its entitlements and identifier, and verify `flags=0x2` plus `-u` afterwards. The file is currently `flags=0x0` with no CMS, which is the one measurable difference from `giveMeRoot`. Whether AMFI accepts a `flags=0x2` setuid platform binary on this kernel is untested.
4. **If it still fails, record it as a platform limit.** Keep `lhook` denial and the setuid scrub, do not add an `AutoPatches` entry for iCleaner, and do not strip the setuid bit silently.

## 7. Discriminating tests

| Test | Expectation | Status |
| --- | --- | --- |
| Read `launchd.log` for the app's exit reason | crash vs hang vs `exit(1)` | **done**: no crash, 23-min run + jetsam, earlier `exit(1)` runs |
| Parse the only iCleaner-related `.ips` | which process, which fault | **done**: `usr/bin` copy, BKS nil-bundle assertion |
| `launchctl procinfo` of the live app | uid/entitlements/codesign | **done**: `mobile`, full platform entitlements |
| `ldid -h` / `codesign -dvvv` of the app | `flags=0x0`, no CMS | **done** |
| Compare with a working setuid helper | `giveMeRoot` is `flags=0x2` | **done (static)** |
| Execute any setuid binary from the shell | should run | **fails `ENOENT`** for `su`, `sudo`, `passwd`, `zz_ic` |
| Attach `taskinfo`/`spindump` to a fresh launch | where it blocks | **not run** (needs an operator-authorized relaunch) |
| Re-sign to `flags=0x2`, keep `06755`, relaunch | trap/hang disappears? | **not run** (mutates the app binary) |
| Boot a kernel variant with `kernel-codesign-invalid` for exec'd platform binaries | runs? | **not run** (requires reboot/kernel work; the profile does not register it on `22H390`) |

## 8. Evidence classification

- **Static (repo/source):** `lhook.c:1382-1383` setuid denial; `tweaksign.sh` scope; hybrid profile is `iphone11,6-d331pap-22H390+24B156`; `22H390` profile does not register `kernel-codesign-invalid`; `boot-hybrid-sep` includes `kernel-exec-setuid` and `kernel-mount-suid` restorations.
- **Exact-firmware:** the 22H390 kernel identity reported by `uname` (`xnu-11417.140.69.706.66~1`, `PATCHED_ARM64_T8020`); 24B156 userland version; the `iCleaner` Mach-O signature structure (thin arm64, `flags=0x0`, no CMS, entitlements slot + DER slot).
- **Live-read-only:** device identity; the 23-minute app run and its jetsam exit; the `exit(1)` runs; absence of any app crash report; the `zt_ic_suid` report contents; `flags=0x2` on `su`/`giveMeRoot`; `ENOENT` on every setuid exec from the shell; `/usr/lib/dyld` missing in the shell's view.
- **Unverified / hardware:** whether `flags=0x2` lets the setuid platform app run; whether the hang is a service handshake or an invalid-page kill; whether the 23-minute process ever rendered UI; how RootHide/Dopamine sign setuid GUI apps elsewhere than this install.

## Verdict

`ISSUES`: Round 8's stated root cause is not supported. The app is not being killed by code-signing policy in the evidence available; it hangs as a background process (or exits `1` cleanly). The one measurable signing defect (`flags=0x0`, no CMS, setuid) is real, and the setuid dylinker gap in the hybrid root is real, but neither is proven to be the cause of iCleaner's failure. The next step needs an operator-authorized relaunch with tracing before any binary is re-signed.
