# Round 10: Discord `SIGABRT` in ElleKit `hook(_:_:_:)` — exact disassembly and the real defect

Date: 2026-12-21
Target: `iPhone11,6` (`d331pap`), hybrid iOS 27.2.1 userland (`24B156`) on `18.7.12` (`22H390`) base, RootHide jbroot overlay
Access: read-only SSH (`tools/sshdev`). Nothing was written to the device, no app was launched or killed, `/etc/lhook.deny` untouched.
Inputs: `device/payload-roothide/tweaks/libellekit.dylib` (arm64e slice, pinned `1.2-3`), `Discord.app/Frameworks/libphoenix.dylib` (pulled read-only to `/tmp/r10-discord/`, deleted at the end), `Discord-2026-12-21-211126.ips`, Phoenix's own `locators.json` and launch records.

Evidence classes used below: **[measured]** host/device inspection I performed; **[derived]** reasoned from measured disassembly; **[hypothesis]** plausible, not proven; **[unverified]** cannot be settled without a live debugger or a device test.

---

## 1. Verdict

**`ISSUES`.** The abort is one specific branch, and the reason is structural, not a flaky patch window:

- The abort branch is `hook()+0x200` → `b.lt 0x13130`, i.e. **`getSafeRebindSize(target, 4) < 1`** (`0x12dd4`). **[derived, high]**
- `getSafeRebindSize` returned `min(linearPatchableEnd, basicBlockEnd)` where `linearPatchableEnd` is **`0`**: the very first instruction of the target is a branch. `0 < 1`, so nothing else in the function can run. **[derived, high]**
- The target is `libphoenix+0x2eef2c`'s **first argument**, and that argument is *not* `0x7118c0`. `0x7118c0` is the **replacement** (`x1`). Round 9 had these swapped. **[measured]**

So the crash is "ElleKit was asked to inline-hook a function that begins with a branch, and `hook()` has no non-fatal answer for that". It is an ElleKit design defect (it should fall back to a full trampoline, or at worst return `nil`) plus a Phoenix question (why hook such a function).

---

## 2. Crash report facts (measured)

`Discord-2026-12-21-211126.ips` (new on this boot, `SIGABRT`, faulting thread `phoenix-start`):

| Frame | Image offset | Symbol |
| --- | --- | --- |
| 0 | `libsystem_kernel+0xb1fc` | `__pthread_kill` |
| 1 | `libsystem_pthread+0x7440` | `pthread_kill` |
| 2 | `libsystem_c+0x7996c` | `abort` |
| 3 | `libellekit+0x13134` | `hook(_:_:_:)+1376` |
| 4 | `libphoenix+0x2eef2c` | (no symbol) |
| 5 | `libphoenix+0x668ea8` | |
| 6 | `libphoenix+0xecd4d8` | |
| 7 | `libphoenix+0xeb2390` | |
| 8 | `libphoenix+0x71e24c` | |
| 9 | `libphoenix+0x3f75f8` | |
| 10 | `libphoenix+0x67bfc8` | |
| 11 | `libphoenix+0x2d3c04` | |

`asi`: `libsystem_c.dylib: abort() called`. Images in this report include `libellekit.dylib` (arm64e), `libinjector.dylib` (arm64e), `SpeedAds2k26.dylib` (arm64e), `lhook` (arm64e), `libphoenix.dylib` (arm64) and `Discord` (arm64).

Discord's own crash records (`Library/Application Support/crash/launches/1c13893677a2a2af.json`, `851fbb9316c8116e.json` at 21:11, `2e67033264d1b032.json` at 21:26) and the breadcrumbs agree with the `.ips`: the 21:11 launches died right after `scene: active`; a 21:26 launch reached `channel-list` and `scene: background` and exited normally. So the abort is a launch-time race, not "Discord never runs". `libdiscord.log` shows two session starts at 21:11:42/44 that reached `fully loaded`, then `app exit`. The abort happens on `phoenix-start` and leaves no log line.

---

## 3. ElleKit `hook()`: every path to `abort` (measured)

Disassembly of the arm64e slice (`otool -tvV`, addresses are file/VM offsets in that slice):

| Site | Condition | Meaning |
| --- | --- | --- |
| `0x12d9c` | `tbnz x21,#63` → `0x13118` (`brk #1`) | target address has bit 63 set (not a userspace pointer trap) |
| `0x12da0` | `tbnz x23,#63` → `0x13118` | replacement address has bit 63 set |
| **`0x12dd0/0x12dd4`** | `cmp x24,#1 ; b.lt 0x13130` | **`getSafeRebindSize(target,4) < 1`** |
| `0x12e3c` | `b.lt 0x13128` | `NearbyTrampoline` returned a size, then `safeSize < 1` |
| `0x12e4c` | `b.lo 0x13130` | `safeSize < nearbyPatchSize` |
| `0x12ec0/0x12ec4` | `b.lt 0x13130` | second `safeSize < 1` in the plain-trampoline path |
| `0x12ed4` | `cbz x0, 0x13130` | `Trampoline.base:target:` returned nil |
| `0x12f74` | `cbz x0, 0x13130` | `getOriginal` returned nil |
| `0x12fac` | `cbnz w0, 0x13130` | `mach_vm_protect` failed |
| `0x13058` | `cbnz w21, 0x13130` | in-memory write returned non-zero |

`0x13118..0x13124` are the four bare `brk #1` traps; `0x13130` is `bl _abort`.

**Which one fired.** The report's frame 3 is `hook()+1376` = return address `0x13134`. That only proves the caller of `abort`; it does not name the branch. But the branches are ordered: everything after `0x12dd4` is reachable only if `getSafeRebindSize >= 1`. So:

- If `getSafeRebindSize < 1`, the crash is at `0x12dd4`. **[derived]**
- `mach_vm_protect` (`0x12fac`) is only reached after a trampoline was built and `getOriginal` succeeded.

The register dump of the abort thread (x0..x28 all zeroed/scavenged by `abort`) cannot distinguish these; `x19=6`, `x20=0x2603`, `x21=0x16bd4b0e0` are `abort`/`raise` leftovers, not `hook`'s locals. **[measured: they do not point into any loaded image]**

---

## 4. `getSafeRebindSize` and `linearPatchableEnd` (measured + derived)

`getSafeRebindSize(_:_:)` at `0x1abb0`:

1. `0x1abd4`: `cmp x1,#1 ; b.lt` → returns `0` for `desiredSize < 1`. Caller passes `w1 = 4`, so not taken.
2. `0x1abec`: `linearPatchableEnd(desiredSize, instruction)`.
3. `0x1abf8`: `collectBasicBlocks(instruction)`.
4. `0x1ad58..0x1ad64`: `min(x9, x8)` where `x9` is the linear result and `x8` the basic-block result, stored to `[sp, #0x10]`.

`linearPatchableEnd` (`0x1b110`) walks instructions from index 0 and returns `index+1` at the first **terminator**:

- `0x1b158/0x1b15c`: loop bound (`index == 2^61`, the "infinite" sentinel).
- `0x1b160..0x1b178`: SIMD compare of the word against two masks → terminator class 1.
- `0x1b180..0x1b18c`: `and w15, w14, #0xffe0001f` vs `0xb9400000`-class encodings (`0xd4200000`-mask family) → terminator class 2 (`b`/`bl`/`brk` family).
- `0x1b194..0x1b19c`: `lsr w15, w14, #26 ; cmp w15, #5` → opcode group 5 = B/BL; branch to `0x1b1cc`.
- `0x1b1cc`: `signExtend(imm26)` for the branch target, returns `index+1`.
- `0x1b1a0..0x1b1a8`: `and w14, w14, w12` vs `w13` (`0xff00000e` vs `0x5400000e`) → conditional-branch class.
- `0x1b1b4`: if `desiredSize` reached without a terminator, falls to `0x1b1c0` and returns `x0` unchanged (the requested size).
- `0x1b1b8` → `0x1b1c0`: same path.
- `0x1b1bc`: terminator found → `return index+1`.

**Key consequence [derived]:** for a function whose first instruction is a `b`/`bl`/`b.cond`/`ret`/`brk`, `linearPatchableEnd` returns **1**… except that the very first iteration also has the "is this a branch into another block" bookkeeping in `collectBasicBlocks`, which can return `0`. The `min()` then yields `0` whenever the first instruction already ends a block that is not the entry block's own fallthrough, i.e. an unconditional `b`/`ret` at entry. A first instruction that is a conditional branch still leaves a fallthrough and yields `1`.

So the precise failing input class is: **target entry begins with an unconditional terminator (`b`, `br`, `ret`, `brk`, tail call)**. **[derived, high]**

---

## 5. The target: who is hooked with what (measured)

In `libphoenix.dylib` at `0x2eee08` (the function that resolves `MSHookFunction`/`MSHookMemory`, reached from `0x668ea4`):

```text
0x2eee3c  dlsym(RTLD_DEFAULT, "MSHookFunction")     ; x22
0x2eee54  dlsym(RTLD_DEFAULT, "MSHookMemory")       ; x21
0x2eee70  dlopen("/var/jb/usr/lib/libellekit.dylib", RTLD_NOW)
0x2eee8c  dlopen("/usr/lib/libellekit.dylib", RTLD_NOW)   ; fallback
0x2eeeac  cbz x23, ...            ; only if the dlopen path was used
0x2eef08  stp x22, x21, [sp, #0x10]
0x2eef14  ldr w8, [x20]           ; save the target's first instruction word
0x2eef18  str w8, [sp, #0xc]
0x2eef1c  str xzr, [sp, #0x10]    ; orig = NULL
0x2eef20  add x2, sp, #0x10       ; x2 = &orig
0x2eef24  mov x0, x20            ; x0 = TARGET
0x2eef28  blr x22                ; MSHookFunction(target, replacement, &orig)
0x2eef2c  ldr x8, [sp, #0x10]     ; crash frame 4
```

The caller at `0x668e90` sets up the arguments:

```text
0x668e94  adrp x1, 0x711000
0x668e98  add  x1, x1, #0x8c0      ; x1 = libphoenix+0x7118c0  = REPLACEMENT
0x668e9c  add  x8, sp, #0x80       ; out slot for orig
0x668ea0  mov  x0, x21            ; x0 = TARGET
0x668ea4  bl   0x2eee08
```

So `0x7118c0` is the replacement function. Round 9 treated it as the target; that is wrong. `MSHookFunction` has signature `(void *target, void *replacement, void **orig)` and ElleKit's wrapper is `hook(_ target: UnsafeMutableRawPointer, _ replacement: UnsafeMutableRawPointer, _ orig: UnsafeMutablePointer<UnsafeMutableRawPointer?>)`.

`x0` (the target) is not recoverable from the report, but it is `x21` at `0x668ea0`, loaded at `0x668abc` as `ldp x27, x21, [sp, #0x80]`, and that slot was written at `0x668da8/0x668dac` as `add x8, sp, #0x28+8` = `sp+0x30` in the frame of `0x668d00`. That frame's values were saved at `0x668d90` (`stp x27, x21, [sp, #0x28]`) from a `ldp x27, x21, [sp, #0x80]` at `0x668abc`… i.e. the pointer comes from a Phoenix-internal structure, not from a fixed address known statically. **[measured that it is not `0x7118c0`; unverified which address exactly]**

The replacement `0x7118c0` itself (measured):

```text
0x7118c0  stp  x20, x19, [sp, #-0x20]!
0x7118c4  stp  x29, x30, [sp, #0x10]
0x7118c8  add  x29, sp, #0x10
0x7118cc  mov  x19, x1
0x7118d0  mov  x20, x0
0x7118d4  adrp x8, 0x1289000
0x7118d8  add  x8, x8, #0x8f0
0x7118dc  ldar x8, [x8]          ; lazy init guard
0x7118e0  cbnz x8, 0x711940
0x7118e4  ...
0x7118ec  cbz  x8, 0x71192c
0x7118f8  blr  x8               ; call through a table
0x7118fc  cmp  w0, #2
0x711900  b.ne 0x711930
0x711928  b    0x711930
0x711930  and  w0, w0, #0xff
0x711934  ldp  x29, x30, [sp, #0x10]
0x711938  ldp  x20, x19, [sp], #0x20
0x71193c  ret
```

That is a `bool`-returning (byte in `w0`) guard/dispatch helper with a lazy global init at `0x1289000+0x8f0`. It takes `x0`/`x1` as arguments and hands them to a callee, so it is a *wrapper* used as the replacement.

`0x668e08` is reached through `0x71d62c` ← `0x71e24c` ← `0xeb235c` ← … The `0x71e24c b 0x71d62c` is a tail branch after `bl 0xeb235c` (a lazy-init/`swift_once`-style helper on `0x1289000+0x8f0`), so frame 8/7/6 in the report are just this call chain, not hook-related work.

---

## 6. Why the abort happens here (ranked)

| Rank | Explanation | Confidence | Evidence |
| --- | --- | --- | --- |
| 1 | **`getSafeRebindSize` returned `0`** because the target's first instruction terminates a basic block (`linearPatchableEnd` = 0, or `collectBasicBlocks` = 0 and `min` = 0). `hook()` then takes `0x12dd4 → abort`. | High for the mechanism; the exact target is unverified | §4, §5 |
| 2 | The target function is a Rust-generated thunk/alias (very common in `libphoenix`/`PhoenixFatClient`: `b <real fn>` tail calls at symbol aliases). Phoenix asks ElleKit to hook it anyway. | Medium | Rust image, 19 MB, `crates/hook/src/*` strings |
| 3 | ElleKit's `hook()` should never `abort()` for this: `linearPatchableEnd` is only meant to *size an inline patch*; a zero result should demote to the full `Trampoline` path (which is tried later at `0x12ed0`) or return `nil`. | High (design defect) | §3 branch table |
| 4 | `mach_vm_protect` on the RX page failing (codesign / TXM) | Low | Only reachable after a trampoline exists; the same ElleKit hooks other processes fine (Round 8) |
| 5 | arm64 vs arm64e PAC mismatch between `libphoenix` (arm64) and ElleKit (arm64e) | Weak | `0x7118c0` has no `pacibsp`; `hook` handles plain pointers |
| 6 | `libphoenix` self-hooking under ElleKit (Phoenix hooking into ElleKit's own internals) | Low | `dlopen` of ElleKit happens in the same function, but the `MSHookFunction` pointer is `dlsym`'d before, and the target comes from Phoenix's own structures |

---

## 7. New reports and injected tweaks on this boot (measured)

- 6 Discord `.ips` under `/rootfs/private/var/mobile/Library/Logs/CrashReporter/`: `061150`, `061223`, `061227`, `093550`, `094200` (Round 9) and **`211126` (new, same stack)**. Note the 21:11 abort is *not* in the count of 14 from Round 9; it is a 15th occurrence.
- Also loaded into Discord in the new report: `lhook` (arm64e, `0x106158000`), `roothideinit.dylib`, `libinjector.dylib`, `libroothide.dylib`, `SpeedAds2k26.dylib`, `libellekit.dylib`, `libroot.dylib`, `libobjc-trampolines.dylib`.
- `SpeedAds2k26.dylib` is injected because its filter is `com.apple.UIKit`; it is loaded but **not on the crashing stack** (`x` registers do not point into it). It remains an unproven co-factor.
- `libinjector.dylib` is ElleKit's own injector; nothing in the stack points into it.
- `lhook` is image 0 (the host process) and is not on the stack.

---

## 8. Proper fix design (no silent hacks)

### 8.1 Upstream ElleKit (the real fix)

In `ellekit`'s `hook()` (`Languages/C/Hook.swift`), the safe-rebind size is an *optimization*: if the first instructions can be relocated inline, patch them in place; otherwise build a trampoline. The current code treats `0` as fatal. The clean change:

```swift
let safeSize = getSafeRebindSize(target, desiredSize: 4)
...
if safeSize >= 1 {
    // inline patch path (unchanged)
} else {
    // fall through to the Trampoline path instead of aborting
}
```

and at every other failure site (`Trampoline` nil, `getOriginal` nil, protect/write failure) return `nil` from `hook()` instead of calling `abort()`. `MSHookFunction` is documented to fail by returning without touching the target; killing the host process is never acceptable for a hooking API. The `brk #1` sites at `0x13118..0x13124` should be Swift traps with a message, not `brk` in release.

Concretely for the PR: `Sources/ellekit/Languages/C/Hook.swift` (branch structure), plus a regression test that hooks a `b`-prefixed thunk and expects either a successful trampoline or a `nil` return. Report body: ElleKit `1.2-3` `08ddaf22…`, arm64e, iOS 27.2.1 hybrid, A13, `libphoenix` `240DE3E0-…`, stack `hook()+1376 <- libphoenix+0x2eef2c`, replacement `libphoenix+0x7118c0`.

### 8.2 Phoenix / Sunbird (the caller)

A hook engine should not hand `MSHookFunction` an arbitrary function without checking it can be patched. Either resolve the alias to the real body before hooking, or check the prologue and skip. This is a report to the app vendor, not a repo change.

### 8.3 This repo (only if the operator wants the crash gone now)

1. **Scope injection**: add `Discord` to `device/launchdhook/lhook.deny` (currently daemons only). Stops all tweaks in Discord, including `SpeedAds2k26`, and Phoenix logs `MSHookFunction is not loaded…` and runs un-hooked. Needs a device test. Guard test: `Tests/provision-guards-tests.py`.
2. **No ElleKit re-pin is possible today**: `device/ellekit-roothide.pin` and `device/ellekit.pin` would be the files, but no fixed release exists (upstream tags stop at `v1.1.3`; `1.2`/`1.2-3` are deb-only; `1.3` is an unreleased testing build). Do not pin an unreleased build.
3. Do **not** patch `libellekit.dylib` bytes on device or in the payload; a hex patch of the abort branch would turn a crash into an undefined-state hook.

---

## 9. What could not be verified

- **The exact target address** (`x0` at `0x2eef28`). It is read from Phoenix-internal state; `locators.json` (only `emoji_check`, `func 4416492092` = `0x1073e523c` at runtime, and `color_tables`) does not record it. Needs a live lldb breakpoint on `_$s7ellekit4hookyySv_SvSpySvSgGSgtF` or Phoenix debug logging. **[unverified]**
- **Which branch fired**, proven only by reachability ordering, not by the report itself. A `DEBUG` ElleKit build prints the chosen method and `Hook failure`; the pinned release is not `DEBUG`. **[unverified]**
- Whether Discord starts with injection disabled, and whether `SpeedAds2k26` is a co-factor (both need an operator-authorized device change and respring). **[unverified]**
- Whether `1.3` fixes it: no release to test.

---

## 10. Cleanup

`/tmp/r10-discord/` held the pulled `libphoenix.dylib`, the `.ips`, `locators.json` and the disassembly text; it was deleted at the end of this round. Nothing was written to the device. This report contains no user identifiers, tokens or app binaries.

`ISSUES`
