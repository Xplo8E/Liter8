# Round 8: Discord instant-crash-on-launch root cause

Date: 2026-12-20
Target: `iPhone11,6` (`d331pap`), hybrid iOS 27.2.1 userland (`24B156`) on `18.7.12` (`22H390`) base, RootHide jbroot overlay
Access: read-only SSH (`tools/sshdev`). Nothing was written to the device; the app was not killed or relaunched by this investigation.
App: `Discord.app` `358.0` (`125070`), `com.hammerandchisel.discord`, under `/var/containers/Bundle/Application/<app-uuid>/`

---

## 1. Verdict

**Root cause: ElleKit's Swift `hook()` aborts inside the Discord "sunbird"/Phoenix runtime when it tries to hook a function that cannot be safely rebound.** It is an interaction between `libphoenix.dylib` (Discord's own Rust hook engine, which `dlopen`s ElleKit and calls `MSHookFunction`/`MSHookMemory`) and `libellekit.dylib` (`1.2-3`). It is not a firmware/hybrid-OS incompatibility of the app by itself, and it is not caused by any `l8*.dylib` from this repo.

Lineage of the 14 Discord crash reports on this device:

| Period | Signal | Stack | Cause |
| --- | --- | --- | --- |
| 2026-12-19 13:37, 13:38, 15:04 | `SIGSEGV`/`SIGTRAP` | `UIKitCore` trait-collection encode, `Network` channel create, `QuartzCore` `-[CALayer actionForKey:]` | Earlier hybrid userland bugs (see `2026-12-19-hybrid27-latent-bugs.md`). These predate the `SpeedAds2k26` install. |
| **2026-12-20 09:24 → 14:49 (11 reports)** | **`SIGABRT`, `abort() called`** | `abort <- hook(_:_:_:)[libellekit.dylib] <- libphoenix.dylib` (thread `phoenix-start`) | **The current, reproducible crash.** Same faulting stack in every one of the 11. |

## 2. Evidence for the same-process abort

Every one of the 11 `SIGABRT` reports has an identical faulting frame set:

```text
0 __pthread_kill          libsystem_kernel.dylib  off 0xb1fc
1 pthread_kill            libsystem_pthread.dylib off 0x7440
2 abort                   libsystem_c.dylib       off 0x7996c
3 hook(_:_:_:)            libellekit.dylib        off 0x13134   <- ElleKit Swift hook()
4 ?                       libphoenix.dylib        off 0x2eef2c
5..13 ?                   libphoenix.dylib
14 _pthread_start         libsystem_pthread.dylib
15 thread_start           libsystem_pthread.dylib
```

- `asi = libsystem_c.dylib: abort() called`, `termination = Abort trap: 6`, thread name `phoenix-start`.
- Registers at the abort match the ElleKit trampoline: `pc` = `abort+148` in `libsystem_c`, `lr` = `0x193806440` = `libsystem_malloc + 0x440`, `x0 = 0`, `x16 = 0x148` (the `abort` stub immediate), `x26 = mach_task_self_`. No permission fault (`esr 0x56000080`, `far 0`): this is a delivered `SIGABRT`, not a bad memory access.
- `libellekit.dylib` offset `0x13134` decodes as a `brk #1` site in the `abort` tail of `ellekit.hook(_:_:_:)`. The function (`0x12bd4`) is a trampoline builder: it patches the target prologue, and for close targets builds a `NearbyTrampoline`/`Trampoline`, otherwise emits an absolute branch. Its failure exits funnel into the same `abort` (`b.lt 0x13130`, `b.lo 0x13130`, `cbz x0, 0x13130`, `cbnz w21, 0x13130`, inside `getSafeRebindSize`).
- `libphoenix.dylib` offset `0x2eef2c` is the instruction right after `blr x22`, where `x22` came from `dlsym(<dlopen'd lib>, "MSHookFunction")`. So Discord's runtime resolved `MSHookFunction` from ElleKit and called it; ElleKit then aborted. ElleKit (`1.2-3`) is the `MSHook*` provider here: it does not export `_MSHookFunction` to `nm -u` consumers of substrate, but it does export the Swift shims `$s7ellekit...hook...` that its `MSHookFunction` wrapper calls.
- Discord's own `libphoenix.dylib` contains the strings `MSHookFunction`, `MSHookMemory`, `/var/jb/usr/lib/libellekit.dylib`, `/usr/lib/libellekit.dylib`, `MSHookFunction is not loaded, so this device is not jailbroken with ElleKit`, `the hook was refused`, ` could not hook ` and a `sunbird:plugin/tweaks@0.1.0` plugin. It is the "Sunbird" tweak runtime, and its `crates/hook/` module does the rebinding.

## 3. Injection: what is and is not loaded into Discord

From `usedImages` of the 11 abort reports:

`lhook`, `roothideinit.dylib`, `libroothide.dylib`, `ellekit/libinjector.dylib`, `libellekit.dylib`, `SpeedAds2k26.dylib`.

- **No `l8*.dylib` is loaded into Discord.** Their filter plists name only specific daemons/apps (`mobileactivationd`, `akd`, `accountsd`, `SpringBoard`, `Preferences`, `coreauthd`, `installd`, `ctkd`, `cfprefsd`, `lsd`, `MobileSafari`, `Files`, …). The 2026-12-19 reports did have `l8files.dylib` and `l8hybrid27.dylib`, but those are different (earlier) crashes.
- **`SpeedAds2k26.dylib` is loaded**, but its filter is `<key>Bundles</key><string>com.apple.UIKit</string>`, so it is injected into every UIKit process, Discord included. It is present in the abort reports but does not appear in the faulting stack, so it is a *possible* co-factor (it hooks UIKit classes in-process before Phoenix starts) and not proven cause. Its `.roothidepatch` link points at `DynamicPatches/AutoPatches.dylib`.
- **`libellekit.dylib` is loaded and is on the faulting stack.** `TweakLoader.dylib -> ellekit/libinjector.dylib` is the loader that `lhook` opens; ElleKit is deployed from this repo (`device/fetch_payloads.sh`, `ellekit.pin`, `ellekit-roothide.pin`).

Cross-check of other processes: 665 `.ips` reports exist; only Discord (11), `Measure` (5) and `Sileo` (1) load `libellekit.dylib`. The `Measure` abort is in `ARKitCore -[ARSISemanticSegmentationTechnique _prepareOnce:]`, and the `Sileo` report is a `SIGKILL` (jetsam/exit), so neither shares Discord's `hook()` abort. There is no evidence that ElleKit aborts generally; the failure is specific to what Phoenix hooks inside Discord.

Not a factor: `etc/lhook.deny` currently contains only `irisind`, `irisin-install`, `irisin-cli`, and Discord is not in `kHardDeny`/`kSetuidDeny`/`kDefaultDeny` in `device/launchdhook/lhook.c`. Adding Discord there would only *hide* the crash by removing the Sunbird runtime's ability to hook, it would not fix anything.

## 4. Why the process is gone: it is a hang, then a kill

From `launchctl procinfo` while a Discord instance was still present: `xpc_service_name = UIKitApplication:com.hammerandchisel.discord[...]`, `DYLD_INSERT_LIBRARIES=/usr/lib/lhook`, `__LHOOK_ROOT=/private/var/containers/Bundle/Application/.jbroot-<16HEX>`, `HOME`/`TMPDIR` in the app's data container.

That instance (`ps` `STAT ?s`, `RSS 0`, `TIME 0:00.00`) disappeared during this investigation without any action from this session. So the visible "instant crash" may include a *hang* (app not progressing, zero CPU) that is later killed, on top of the `SIGABRT` reports. The `SIGABRT` reports are the only ones with a real, repeating stack. `Discord` is not currently listed by `launchctl list`, so the exit status of the last launch cannot be read from launchd.

`libdiscord.log` (Discord's own log, last entries `2026-12-20T07:49:57Z`): the runtime reaches `core:first_frame`, `store_hydrated`, `gateway_connect`, and `gates consent=false known=false`, then the log stops. There is no plugin/hook error line in it: the abort happens on the `phoenix-start` thread, and Phoenix's log does not get a chance to write.

## 5. Ranked causes

| Rank | Cause | Confidence | Evidence |
| --- | --- | --- | --- |
| 1 | ElleKit `hook()` aborts while Phoenix hooks a Discord function: target prologue cannot be safely rebound (unsupported instruction/alignment, or the trampoline/patch-size checks fail). | High that this is the crashing call; medium for the exact internal check | Identical 11-report stack; ElleKit disassembly shows all failure exits abort; `esr`/`far` show a real `SIGABRT` |
| 2 | `SpeedAds2k26.dylib` (global `com.apple.UIKit` filter) changes Discord's in-process UIKit state so Phoenix's later hook aborts. | Low-medium, unproven | Loaded in every abort report; not on the stack; no `l8*` tweak loaded |
| 3 | Discord/Phoenix (`358.0`) expects a different hook engine ABI than ElleKit `1.2-3` provides (e.g. `MSHookMemory`/`MSHookFunction` semantics). | Low-medium | Phoenix `dlsym`s both names; only ElleKit provides them; no report shows a missing-symbol message |
| 4 | Hybrid iOS 27 userland vs the app's own UIKit/CoreGraphics expectations. | Low for *this* crash | The 2026-12-19 crashes fit this category; the 2026-12-20 ones are all in `hook()` |

## 6. Discriminating tests (none run: each needs an operator action)

1. **Injection off for Discord.** Add `Discord` to `/etc/lhook.deny` (or `etc/lhook.deny` via `device/finalize.sh`), respring/reboot, tap Discord:
   `printf '\nDiscord\n' >> /etc/lhook.deny` (mutating; **unverified**, and hides the crash rather than fixing it).
   Expected if cause 1: no `SIGABRT` from `hook()`, and Phoenix either disables tweak plugins (it prints "MSHookFunction is not loaded, so this device is not jailbroken with ElleKit") or crashes elsewhere. This separates "ElleKit abort" from "Discord itself".
2. **Disable only `SpeedAds2k26`.** Move `/usr/lib/TweakInject/SpeedAds2k26.dylib` and its `.plist` aside (mutating; unverified), respring, launch:
   Expected if cause 2: the abort stack disappears.
3. **Fresh ElleKit.** Compare the installed `libellekit.dylib` with the pinned `ellekit.deb` from `device/ellekit.pin` (`dpkg -l ellekit` shows `1.2-3`) and, if not identical, reinstall the pinned build. Then re-launch and compare the report's `hook()` offset.
4. **Read Phoenix's own log.** It logs `hooked <x>` / `unhooked` / ` could not hook ` to the Discord log. Check `<data-container-uuid>/Library/Application Support/logs/` for a second log file after a launch with a crash: the last `hooked`/` could not hook ` line names the target.

## 7. Proper fix

- **Belongs to this repo (provable):** the injection set is ours. The smallest correct change is to scope `SpeedAds2k26`'s filter away from all-UIKit, or to exclude Discord from tweak injection while the abort is unresolved. Both are policy changes that need the operator's decision and a device test; neither is a code fix to ElleKit.
- **Not fixable in this repo:** the abort itself is inside ElleKit's `hook()` reached from Discord's `libphoenix.dylib`. A real fix is an ElleKit version/behaviour change (pin a newer ElleKit, or make Phoenix not hook), which is an upstream matter. Liter8 can only pin, scope, or deny.
- **Not supported by evidence:** a claim that the hybrid OS "can't run Discord". The 2026-12-20 reports do not point at UIKit or the kernel.

## 8. Repo files that would change (only if the operator picks an injection-scope fix)

- `device/fetch_payloads.sh`, `device/ellekit.pin` (only if re-pinning ElleKit).
- `device/finalize.sh` (deploys `etc/lhook.deny` merges; `lhook.deny` merge path at ~1764).
- `device/launchdhook/lhook.deny` (if Discord is added to the tunable deny list) or `device/launchdhook/lhook.c` (only for a compile-time list; avoid).
- `Tests/provision-guards-tests.py` (guard test for any deny-list change).
- Third-party tweak filters (`/usr/lib/TweakInject/SpeedAds2k26.plist`) are **not** this repo's files; they belong to `com.bvn.speedads2k26.r2`.

## 9. What could not be verified

- The exact ElleKit internal check that fails (all abort exits are the same `brk`; the register state does not distinguish them). Needs a live lldb attach or ElleKit debug logging.
- Whether Discord would run without any injection at all (test 1 not run; no operator authorization to mutate or relaunch).
- Whether the `SpeedAds2k26` filter is a contributing factor (test 2 not run).
- The exit status of the last launch (launchd has no record of Discord now).
- All 14 reports are from the app's own container and the shared `osanalytics` `DiagnosticReports` directory (`/rootfs/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.osanalytics/DiagnosticReports/`); no report was found in the default CrashReporter directories, which are empty on this device.
