# Round 9: Discord `SIGABRT` inside ElleKit `hook(_:_:_:)` (crash slice)

Date: 2026-12-21
Target: `iPhone11,6` (`d331pap`), hybrid iOS 27.2.1 userland (`24B156`) on `18.7.12` (`22H390`) base, RootHide jbroot overlay
Access: read-only SSH (`tools/sshdev`). Nothing was written to the device, no app was launched or killed by this round, `/etc/lhook.deny` and app files untouched.
App: `Discord.app` `358.0` (`125070`), `com.hammerandchisel.discord` (Phoenix / Sunbird build, data container `.../Data/Application/C5B70B10-…`)
Installed hook engine: `ellekit 1.2-3` (`iphoneos-arm64e`), `libellekit.dylib` SHA-256 `08ddaf22…73f90`, UUID `7339385D-…-A735F5072657`

---

## 1. Verdict

**`ISSUES`.** The abort is ElleKit refusing to rebind a function in Discord's own `libphoenix.dylib`, and the target it was asked to rebind is `libphoenix.dylib + 0x7118c0` (Phoenix's JIT/hookable-code writer). ElleKit's `hook()` computes a safe patch window from that address and aborts when the window is not usable; `1.2-3` has no fallback for that case, it calls `abort()`.

Two facts narrow this below "generic ElleKit bug":

- The same call also lands on a **non-`pacibsp` prologue inside a Rust binary**. Nothing in this path is arm64e-pointer-authentication specific: `libphoenix.dylib` is `arm64` (not `arm64e`), `0x7118c0` starts `stp x20, x19, [sp, #-0x20]!` and the whole `__text` contains **zero** `pacibsp` instructions.
- The installed ElleKit is byte-identical to the repo's pinned RootHide `1.2-3`, and there is **no newer upstream release to pin**: upstream tags stop at `v1.1.3`; `1.2` and `1.2-3` are debs on `ellekit.space` / `roothide.github.io`. A `1.3` build exists only as an unreleased public-testing build (opa334, 2026-12-01).

So re-pinning ElleKit is not an available fix today. What is available is scoping injection or reporting the exact upstream defect; §7 says which.

## 2. Reports on the current boot (evidence)

This boot: `kern.boottime` 2026-12-21 06:10:17, session `4E484F96-…`. Three Discord reports are from this boot, all identical:

| Report | Signal | Faulting thread | Top frames |
| --- | --- | --- | --- |
| `Discord-2026-12-21-061150.ips` | `SIGABRT` | `phoenix-start` | `abort+148 <- hook(_:_:_:)+1376 <- libphoenix+0x2eef2c` |
| `Discord-2026-12-21-061227.ips` | `SIGABRT` | `phoenix-start` | same |
| `Discord-2026-12-21-093550.ips` | `SIGABRT` | `phoenix-start` | same |
| `Discord-2026-12-21-094200.ips` | `SIGABRT` | `phoenix-start` | same |

14 `SIGABRT`s with this exact stack now exist (11 at Round 8, 3 new on this boot). The other 4 Discord reports are unrelated: 3 `SIGSEGV`/`SIGTRAP` on 2026-12-19 (hybrid-27 userland bugs, already covered by Round 4 notes) and 1 `SIGKILL` on 2026-12-20 09:24:19 (`0x8BADF00D`, "Failed to terminate gracefully after 5.0s", 8.22 s CPU) which is the watchdog kill of the hung launch, not the abort.

Faulting thread state (`Discord-2026-12-21-094200.ips`):

- `pc` = `libsystem_kernel + 0xb1fc` (`__pthread_kill`), `lr` = `libsystem_pthread + 0x7440`, `x0 = 0`, `x16 = 0x148` (the `abort` stub immediate), `x26 = mach_task_self_`.
- `esr` = `0x56000080` (delivered signal, not a fault), `far = 0`. It is `SIGABRT`, not a memory error.
- `instructionByteStream.beforePC` decodes as `... mov w16, #0x148 ; brk #0x1`; `atPC` begins `b 0x24bc6040` (libsystem_c). So the crashing instruction is the `brk #1` emitted by the Swift runtime's `_abort`, reached from `hook()`.

`usedImages` for the same report: `libellekit.dylib` (`#13`, base `0x106524000`, size `147456`, arch `arm64e`, path `<jbroot>/usr/lib/libellekit.dylib`), `libinjector.dylib` (`#10`), `SpeedAds2k26.dylib` (`#12`), `libphoenix.dylib` (`#8`, base `0x1076b8000`, size `18759680`, arch `arm64`). `lhook` is `#0`. No `l8*.dylib` is loaded.

## 3. Which ElleKit is loaded (pin comparison)

The loaded image and the pins:

| Artifact | SHA-256 | UUID | Note |
| --- | --- | --- | --- |
| `/usr/lib/libellekit.dylib` on device | `08ddaf22…73f90` | `7339385D-…` | 787088 bytes, `arm64+arm64e` fat |
| `device/payload-roothide/tweaks/libellekit.dylib` | `08ddaf22…73f90` | `7339385D-…` | **identical** to the device copy |
| same binary, `arm64e` slice | `072b0b9a…1cdf` | | |
| code up to `LC_CODE_SIGNATURE` (both copies) | `b92c88dc…f147` | | only the appended signature differs |
| `device/ellekit-roothide.pin` expected deb | `741d3ffd…14d3`, `ellekit_1.2-3_iphoneos-arm64e.deb` | | `dpkg-query` reports `ellekit 1.2-3 install ok installed` |

The installed file is the pinned build, ad-hoc re-signed (which is expected: `tweaksign.sh` re-signs `flags=0x2`). There is no version drift to explain the crash.

`device/ellekit.pin` pins the *rootless* `ellekit 1.2` (`iphoneos-arm64`), a different package; this RootHide device uses `ellekit-roothide.pin`.

## 4. ElleKit disassembly: the abort sites

From `/usr/lib/libellekit.dylib` (`arm64e` slice, disassembled with the host toolchain's `otool -tvV`):

`$s7ellekit4hookyySv_SvSpySvSgGSgtF` at `0x12bd4`:

- `0x12db0 bl getSafeRebindSize_07desiredE0` with `x0 = target`, `x1 = 4`.
- `0x12dd4 b.lt 0x13130` when the returned size `< 1`.
- `0x12e3c b.lt 0x13128` / `0x12e4c b.lo 0x13130` in the `NearbyTrampoline` path (`maxPatchSize` checks).
- `0x12ec4 b.lt 0x13130`, `0x12ed4 cbz x0, 0x13130` (`Trampoline.base:target:` returned nil).
- `0x12f74 cbz x0, 0x13130` (`getOriginal` returned nil).
- `0x12fac cbnz w0, 0x13130` (`mach_vm_protect` failed).
- `0x13058 cbnz w21, 0x13130` (hook-memory write status non-zero).
- `0x13130 bl _abort`; `0x13118..0x13124` are bare `brk #1`.

`0x13134` is the *return address* recorded in the report (the frame above `abort`), i.e. `hook()+1376` = `0x12bd4 + 1376`. It is the instruction after `abort`'s call site in the function, so the report alone does not say which of the branches above was taken.

`getSafeRebindSize_07desiredE0` at `0x1abb0`:

- `0x1abd4 cmp x1, #1 ; b.lt 0x1ae5c` (hard-coded `desiredSize = 4`, so not taken).
- `0x1abec bl linearPatchableEnd(desiredSize:instruction:)` → `$N4`.
- `0x1abf8 bl collectBasicBlocks(...)` → `$L4`.
- `0x1ad5c..0x1ad64` returns `min(linearEnd, basicBlockEnd)`.
- `0x1b0fc..0x1b10c` are `brk #1` (integer traps), `0x1ae5c` returns `0` when `desiredSize < 1`-style guard fails.

`linearPatchableEnd_…N4` at `0x1b110` is the decoder that walks instructions until it sees a terminator; it returns `0`/`nil` when the first instructions cannot be rebased within the requested size (the `0x1b1c0` return path with `x0 = 0`).

The `MSHookFunction` wrapper is a tail branch, not a hook implementation of its own:

```text
_MSHookFunction:                        b  $s7ellekit4hookyySv_SvSpySvSgGSgtF
_$s7ellekit14MSHookFunctionyySv_SvSpySvSgGSgtF:  b  $s7ellekit4hookyySv_SvSpySvSgGSgtF
```

So Phoenix's `dlsym(…, "MSHookFunction")` call goes straight into the Swift `hook()` above, and all its failure paths end in the same `abort()`.

## 5. Phoenix side: the caller and the target

`libphoenix.dylib` (`arm64`, UUID `240DE3E0-…`, 19.67 MB; pulled read-only to a temporary host directory and inspected with `otool`):

At `0x2eee08` (the function that starts the `MSHookFunction`/`MSHookMemory` resolution, called from `0x668ea4`):

```text
0x2eee3c  dlsym(-2, "MSHookFunction")            ; RTLD_DEFAULT first
0x2eee54  dlsym(-2, "MSHookMemory")
0x2eee70  dlopen("/var/jb/usr/lib/libellekit.dylib", 2)
0x2eee88  cbnz x0 -> 0x2eeea4
0x2eee8c  dlopen("/usr/lib/libellekit.dylib", 2)
0x2eeeac  ...
0x2eef08  stp x22, x21, [sp, #0x10]               ; x22 = MSHookFunction, x21 = MSHookMemory
0x2eef14  ldr w8, [x20]                           ; read target prologue word
0x2eef18  str w8, [sp, #0xc]
0x2eef1c  str xzr, [sp, #0x10]
0x2eef20  add x2, sp, #0x10                       ; x2 = &orig
0x2eef24  mov x0, x20                            ; x0 = target
0x2eef28  blr x22                               ; -> ElleKit hook()
0x2eef2c  ldr x8, [sp, #0x10]                     ; crash report's frame 4
```

`0x2eef2c` is exactly the instruction after `blr x22`, matching the report. `x0` (target) and `x1` (replacement) are not preserved in the report's register dump, but x0/x1 were restored to 0 by `abort()`.

Target identification: the `locators.json` of the Phoenix runtime records a successful patch of `emoji_check` with `{"func": 4416492092, …}`. In `Discord-2026-12-21-094200.ips` that address (`0x1073e523c`) lies in `DiscordMediaEngine` at offset `0x4ad23c`, where the instruction is `b.hs 0x4ad29c` inside a Rust drop-loop; that is a plausible hook target. `0x7118c0` (the other address that a Phoenix `MSHookFunction` call path reaches, via `0x71d62c`, which is branched to from `0x71e24c` after `bl 0xeb235c`) is:

```text
0x7118c0  stp  x20, x19, [sp, #-0x20]!
0x7118c4  stp  x29, x30, [sp, #0x10]
0x7118c8  add  x29, sp, #0x10
0x7118cc  mov  x19, x1
0x7118d0  mov  x20, x0
0x7118d4  adrp x8, ...            ; ldar on a guard
0x7118dc  ldar x8, [x8]
0x7118e0  cbnz x8, 0x711940       ; slow path
```

This is a small guard-and-dispatch function with `ret`-terminated branches. It has no `pacibsp`, no BTI landing pad, and a plain `stp` prologue. Which of the two (or another) address was in `x0` cannot be settled from the report, because ElleKit's abort discards the arguments. Phoenix's own `libdiscord.log` does not record it either: the log (`852` lines, last entry 2026-12-21 02:41:58) contains no `phoenix`, `hook`, `hooked`, ` could not hook ` or plugin-error line. Its last lines are a normal session start (`first_screen +1624ms`) followed by a video background-state line; the abort on `phoenix-start` writes no log line.

Phoenix strings around the hook engine (`__cstring`): `crates/hook/src/image.rs`, `crates/hook/src/sorted.rs`, `crates/hook/src/pattern.rs`, `MSHookFunction is not loaded, so this device is not jailbroken with ElleKit`, `the hook was refused`, ` could not hook `, ` hooked the guest and host vtables`. None of these are in the log.

## 6. Why ElleKit aborts here (ranked, with what is proven)

| Rank | Explanation | Confidence | Evidence |
| --- | --- | --- | --- |
| 1 | **ElleKit `1.2-3` cannot rebind the target prologue it was given**: `getSafeRebindSize` returned `< 1` (or a later `Trampoline`/`getOriginal`/`mach_vm_protect`/write step failed), and every failure path in `hook()` calls `abort()`. The target is a short or non-standard Rust function prologue in an `arm64` (non-PAC) image. | **High** that this is the mechanism; medium for the exact branch | §4 disassembly, identical 14-report stack, `esr`/`far` proving a deliberate abort |
| 2 | **No newer ElleKit is available to test**: installed == pinned == `1.2-3`; upstream tags stop at `v1.1.3`; `1.3` has no release | Proven by §3 and tag listing | |
| 3 | `SpeedAds2k26.dylib` (filter `Bundles: com.apple.UIKit`, so injected into Discord) changes in-process state before Phoenix starts | Low-medium, unproven | Loaded in every report, not on the stack, `nm` on the device copy produced no hook symbols to blame |
| 4 | arm64e PAC/BTI incompatibility between Phoenix and ElleKit | **Weak** | `libphoenix.dylib` is `arm64`, `0x7118c0` has no `pacibsp`, and `__text` of Phoenix contains no `pacibsp` at all |
| 5 | TXM / missing code-injection permission | **Not supported** | `mach_vm_protect` failure is only one of the abort branches and cannot be distinguished; the same ElleKit hooks work in other processes (Round 8: `Measure`, `Sileo` load ElleKit without this abort) |
| 6 | A known upstream ElleKit 1.2-3 bug with a published fix | **Not found** | Upstream issues mentioning Discord are unrelated (`#36` "Hook Crash CODESIGNING 2 Invalid Page", closed); no release after `v1.1.3` |

Important nuance for the mechanism: ElleKit's own source (`ellekit/Languages/C/Hook.swift`, `Orig.swift`, `Trampoline/Trampoline+Location.swift`) has `Trampoline.init` returning `nil` on builds without `DEBUG`, and `findLocation()` scans 128 MB from `base` for a `pacibsp` victim. In this Discord process that scan starts inside `libphoenix.dylib`'s mapping, which contains no `pacibsp`, so a trampoline attempt there is hopeless, and the code then takes the aborting path instead of skipping the hook. That is a design defect in `hook()`: an unroutable hook should return `nil`, not `abort()`.

## 7. Long-term fix design

What this repo can do, in order of evidence:

1. **Report upstream (correct, no repo change).** The actionable defect is in `hook()`: every failure branch (`getSafeRebindSize < 1`, `Trampoline` nil, `getOriginal` nil, protect/write failure) ends in `abort()`, so a hook that cannot be routed kills the host process. It should return `nil` and let the caller (`libphoenix.dylib`'s `MSHookFunction` wrapper, which already handles a `NULL` orig) decide. Include: ElleKit `1.2-3` (`08ddaf22…`), iOS 27.2.1 hybrid on A13, `libphoenix.dylib` `240DE3E0-…`, the stack `hook()+1376 <- libphoenix+0x2eef2c`, and the `0x7118c0` prologue. Same for Phoenix/Sunbird: a hook engine should not call `abort()`-prone APIs on arbitrary Rust functions without checking the prologue can be patched.

2. **Scope injection (repo change, operator decision).** `device/launchdhook/lhook.deny` currently lists daemons only; Discord is not in it, and `lhook.c`'s hard/default deny sets do not include it either. Adding `Discord` would stop `lhook` from injecting `TweakLoader.dylib -> ellekit/libinjector.dylib`. That hides the crash but also disables all tweaks in Discord (including `SpeedAds2k26`), and Phoenix would then log "MSHookFunction is not loaded…" and run un-hooked. It is not a fix for ElleKit, and it needs a device test.

3. **Scope the global tweak (not this repo's file).** `SpeedAds2k26.plist` filters `com.apple.UIKit`, so it loads into every UIKit app. It is the only non-system tweak injected into Discord besides ElleKit itself. Narrowing that filter is the smallest change that removes a possible co-factor, but it belongs to `com.bvn.speedads2k26.r2`, and it is unproven as a cause.

4. **Re-pinning ElleKit is not possible yet.** `device/ellekit-roothide.pin` and `device/ellekit.pin` would be the files to change if a fixed release existed. When `1.3` is released, re-evaluate: pin it, re-run the fixture/host tests, and re-check the abort offset in a new report. Do not pin an unreleased testing build.

Do **not** change `lhook.c`'s compile-time deny lists for this; the tunable `lhook.deny` is the supported path, and `finalize.sh:1764-1787` merges it.

## 8. Repo files that would change (only if the operator picks option 2 or 4)

- `device/launchdhook/lhook.deny` (option 2) and the guard test in `Tests/provision-guards-tests.py`.
- `device/ellekit-roothide.pin`, `device/ellekit.pin`, `device/fetch_payloads.sh` summary (option 4, only once a fixed release exists).

## 9. What could not be verified

- **The exact abort branch** (which check returned failure). The report's `0x13134` is the return address, all branches share `abort`, and the arguments (`x0` target, `x1` replacement) are gone. Needs a live lldb attach or ElleKit debug logging (a `DEBUG` build prints `finding size`, the chosen method and `Hook failure`).
- **The exact hook target** (`x0`). `locators.json` points at `emoji_check` = `DiscordMediaEngine+0x4ad23c`; the `0x71d62c` path reaches `libphoenix+0x7118c0`. The report cannot distinguish them.
- Whether Discord starts with injection disabled (test not run: it needs an operator-authorized `/etc/lhook.deny` change, respring and a Discord launch).
- Whether `SpeedAds2k26` is a co-factor (test not run, same reason).
- Whether a newer ElleKit fixes it: no release exists to test.

## 10. Cleanup

The pulled copies (`libellekit.dylib`, `libphoenix.dylib`, `DiscordMediaEngine`, the `.ips` reports and the `otool` output) lived in the host temporary directory `/var/tmp/r9-discord` and were deleted after inspection. Nothing was written to the device, and no user content (messages, tokens, account IDs, e-mail addresses, ECIDs, serial numbers) is reproduced here; `libdiscord.log` was only searched for hook/Phoenix lines and nothing matched.

`ISSUES`
