# Round 11 research slice `r11-powerd-bank0`

- **Date:** 2026-12-22
- **Agent:** research sub-agent (read-only; one repo file written: this report)
- **Repository:** Liter8, `main`, head `74186cc`
- **Target analysed:** hybrid iOS 27 userland `24B156` `powerd` on the `22H390` kernel, iPhone XS Max class (`iPhone11,6`, `D331p`, `T8020`), as measured in `ROUND10_R9_BOOT_VERIFY.md`
- **Inputs (host):**
  - `powerd`: `/private/tmp/l9/os24/System/Library/CoreServices/powerd.bundle/powerd` (arm64e, `24B156`, 844,960 bytes; `otool -V -t` plus a byte-level CFString/reference decoder)
  - kernel: `~/Documents/code/firmware-research/22H390/22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6` (`22H390`, `xnu-11417.140.69.706.66~1 RELEASE_ARM64_T8020`)
  - deployed patch records: `~/Documents/code/firmware-research/work-d331pap-hybrid27/patch-records/boot-kernel.json` (2,105 records, the set measured in Round 10) and `patch-records/boot-kernel-r8-2108-bak.json`
  - `Sources/Liter8Core/Resolvers/Kernel/KernelHybridBatteryPackResolver.swift` at `74186cc`
  - `docs/research/ROUND9_R7_BATTERYPACK_FREEZE.md`, `docs/research/ROUND10_R9_BOOT_VERIFY.md`
- **Evidence classes:** **[HW]** measured on device (quoted from Round 10), **[LOG]** device log text, **[STATIC]** disassembly/source on the host, **[INFER]** reasoned, **[UNVER]** not checkable here.
- **Not available this slice:** the exact 2,105-record kernelcache image (`CFW/kernelcache.release.iphone11` was not present in the work directory), so the deployed cave words were not re-disassembled; they were read from `boot-kernel.json` instead.

---

## 1. Verdict

`ISSUES`

The `bank[0] has no BatteryData property` line is **log noise over a real functional gap**, not a charging failure. `powerd` reads `BatteryData` per bank only to build its own cached per-bank array, and it tolerates a missing value (`bankEntry[bank].data = NULL`, `count = 0`) without aborting the pack loop. What is actually lost is cell-level data (per-cell `CellData`) for the single bank, and the bank's health/auth dictionary.

The Round 7 freeze is **not** caused by a lock the shim itself holds. In `22H390` the `[x20, #0x210]` `IOLock` is taken at `0xfffffff0094986e4` and released at `0xfffffff0094986f0`, i.e. **after** the `setProperty` call at `0xfffffff0094986dc` that the shim replaces. The shim therefore ran **unlocked**, which refines (not confirms) the Round 9 report: it only hypothesised the lock was held and marked the state unproven, so the lock-based deadlock explanation does not apply to that exact word. What the shim did do was run a full child-iterator walk, `metaCast`, `setProperty` on an iterator-owned child, and then re-enter `AppleSmartBattery`'s own `setProperty` from inside that setter, all in the early-boot single-threaded probe path.

A safe fix exists and is small: publish the static bank keys (`PackID`, `BankID`, `BatteryData`) from `AppleBatteryAuth::start` **on `self`**, before `registerService`, using the same `setProperty` helper the `PackIndex` hook already uses, and keep the `AppleSmartBattery` `BatteryData` hook limited to the `VirtualTemperature` mirror (its Round 6 shape). No child iterator, no `metaCast`, no cross-object mutation, no lock acquisition. If a live `BatteryData` refresh is wanted later, it goes on `AppleBatteryAuth`'s own property path (`IORegistryEntry::setProperty` on the auth entry), never by walking children from the pack's setter.

---

## 2. Evidence

### 2.1 `powerd` `_readPackAndBankBatteryData`: what it reads and what a missing `BatteryData` costs

`_readPackAndBankBatteryData` is a `__cstring` name at file offset `0x87b57`; the body is the function starting at `0x100049c34` (arm64e, `__TEXT,__text`), which is called from the battery-poll path. Key path:

```text
; x19 = context object, x26 = pack IORegistryEntry (from _findPackEntry), x21 = allocator
0x10004a1fc  cbz  w8, 0x10004b5c8            ; no packs -> out
0x10004a22c  adr  x28, "AppleSmartBatteryPack"
0x10004a3dc  bl   _IORegistryEntryCreateCFProperties(pack, &props, x21, 0)
0x10004a440  str  w24, [x27, #0x4]           ; per-pack index
0x10004a448  adr  x1, <CFString "BatteryData">
0x10004a450  bl   _CFDictionaryGetValue(props, "BatteryData")
0x10004a458  bl   _CFDictionaryGetTypeID
0x10004a45c  cbz  x25, 0x10004a870          ; <-- no BatteryData on the PACK -> error log, continue
0x10004a46c  cmp  x0, x23 / b.ne 0x10004a870 ; wrong type  -> error log, continue
0x10004a474  stp  x26, x25, [sp, #0x88]      ; keep pack + its BatteryData
...
0x10004aee4  <bank loop starts, x27 = bank index>
0x10004aef8  bl   _IORegistryEntryGetChildIterator(pack, "IOService", &it)
0x10004af54  mov  x0, x26 / adr x1, "AppleSmartBatteryBank"
0x10004af60  bl   _IOObjectConformsTo             ; count matching bank children
0x10004af68  cmp  x27, w23, uxtw / b.eq 0x10004b024   ; bank[i] found
0x10004b024  bl   _IOObjectRelease(it)
0x10004b040  bl   _IORegistryEntryCreateCFProperties(bank, &bankProps, x21, 0)
0x10004b060  bl   _CFDictionaryGetValue(bankProps, "BatteryData")
0x10004b068  cbz  x0, 0x10004b138         ; <-- THE LOG SITE
0x10004b138  bl   _os_log_type_enabled(..., 0x10)
0x10004b148  cbnz w0, 0x10004b368         ; -> __os_log_error_impl "%s: bank[%u] has no BatteryData property"
0x10004b14c  bl   _CFRelease(bankProps)
0x10004b154  stur wzr, [x29, #-0xa0]      ; count = 0
0x10004b160  bl   _IORegistryEntryGetChildIterator(bank, "IOService", &it)  ; cells
0x10004b1f0  bl   _IOObjectConformsTo(cell, "AppleSmartBatteryCell")
```

The per-bank cache entry is `count` at `entry+0x8` and `data` at `entry+0x10` inside a `malloc_type_calloc` array (`0x10004aec4`; 24 bytes per entry, `0x10004b1b4..0x10004b1c8`). The missing-`BatteryData` path stores `count = 0` and `data = NULL` (`0x10004b24c..0x10004b264`) and then falls into the same cell-count loop as a present one. Downstream:

- `_batteryBankDataForPack` (`0x10004bf3c`) returns `nil` for this bank, logging `%s(%u,%u): batteryData is nil` through `0x100075674` (only when that log level is enabled).
- `getBankBatteryData:bankIndex:` returns nil for bank 0; the caller logs `Failed to get bank battery data for pack %u` via `0x1000714fc`.

So the failure is confined to the bank's data consumers (cell-level gauging/health input), and the pack's own `BatteryData` (which `AppleSmartBattery` does publish **[HW]** Round 10 §2) still drives the pack-level path. `AppleSmartBatteryBank` membership itself works: `_findBankEntryByIndex` (`0x10004aee4` region) matches the child by `IOObjectConformsTo(child, "AppleSmartBatteryBank")`, which the metaclass insert satisfies, and the bank entry is found (Round 10 shows `PackIndex = 0` on `AppleBatteryAuth` and no `AppleSmartBatteryBank[%u] not found` line).

Selector/key strings the bank path touches, from `__objc_methname` / `__cstring`: `PackIndex`, `PackID`, `BankCount`, `BatteryData`, `CellData`, `AppleSmartBatteryBank`, `AppleSmartBatteryCell`, `getBankBatteryData:bankIndex:`, `_batteryBankDataForPack`. There is **no** `BankID` string anywhere in `24B156` `powerd` (`BankID` occurs 0 times in the file), while `PackID` occurs once. `powerd` reads `PackIndex` from the `AppleSmartBatteryPack` property table at `0x1000311ec`/`0x100031414` (`xpc_dictionary_get_value`/`get_int64` on a cached dictionary), not from the bank entry.

### 2.2 Functional impact, ranked

1. **Cell data for the bank is dropped** [STATIC]: `CellData` is read per `AppleSmartBatteryCell` child and stored into the bank entry whose `data` is nil, so it is discarded. On a one-bank device this is the whole cell-level table.
2. **Bank health/auth dictionary missing** [STATIC]: consumers of `AppleSmartBatteryBank` `BatteryData` (health, DAS battery triggers) see nothing for bank 0. Round 10 §3 shows `dasd` still receiving `/device/system/battery/dataDictionary` triggers and making normal decisions, so this is degraded input, not a broken trigger.
3. **Charging is not affected** [INFER]: charging state comes from the pack-level properties (`IsCharging`, `ExternalConnected`, `AdapterDetails`, `BatteryInstalled`) that `powerd` reads from `AppleSmartBattery` at `0x100049c34`'s early section (`0x100049d14..0x100049d9c`), which Round 10 confirms are present.
4. **Log spam** [LOG]: one error line per bank per poll (about every 20 s), plus the associated `__os_log_error_impl` work.

### 2.3 Why the Round 7 freeze happened (lock question re-examined)

`22H390` `AppleSmartBattery` battery-data path at the hook (hook VA `0xfffffff0094986dc`, enclosing function start `0xfffffff009497bc8`):

```text
0xfffffff0094986d0  ldr  x1, [x?, #...]        ; BatteryData OSSymbol
0xfffffff0094986d4  mov  x0, x20               ; AppleSmartBattery *
0xfffffff0094986d8  mov  x2, x19               ; newDict
0xfffffff0094986dc  bl   IORegistryEntry::setProperty   <-- HOOKED
0xfffffff0094986e0  ldr  x0, [x20, #0x210]
0xfffffff0094986e4  bl   IOLockLock            (0xfffffff007eab740)
0xfffffff0094986e8  ldrh w22, [x20, #0x21a]
0xfffffff0094986ec  ldr  x0, [x20, #0x210]
0xfffffff0094986f0  bl   IOLockUnlock          (0xfffffff007eac3b8)
```

Findings from this slice:

- The lock/unlock pair bracketing the hook is `0xfffffff0094986e4`/`0xfffffff0094986f0`; the hook word is `0xfffffff0094986dc`, **before** the lock. `ROUND9_R7_BATTERYPACK_FREEZE.md` §2.2 said the lock state at the hook was "not proven"; this slice shows it is not held.
- In the whole enclosing function (`0xfffffff009497bc8..0xfffffff009499394`) the only `[x20, #0x210]` accesses are `0xfffffff0094986e0`/`0xfffffff0094986ec`, and the only lock/unlock calls are `0xfffffff0094986e4`/`0xfffffff0094986f0`. So the shim does not run inside that `IOLock`, and "deadlock on `0x210`" is not the mechanism.
- `AppleSmartBattery::start` (`0xfffffff009482c58`) also uses the lock (`0xfffffff009486c64`/`0xfffffff009486c68` are `ldr x0,[x20,#0x210]` + `IOLockUnlock` inside the helper `0xfffffff009486b68`), again as a short critical section around a member read, not held across the probe.

Mechanism ranking after this slice [INFER, all still unproven on hardware]:

1. **Re-entrant mutation of the property table from its own setter.** The shim called `setProperty` on `AppleSmartBattery` (tail) *and* on the child inside the `setProperty` call frame. `IORegistryEntry::setProperty` (`0xfffffff00852fd34`) takes the object's property table, calls `[table, +0x128]` to insert, then walks entries and calls `setProperty` on each (its own vtable dispatch at `0xfffffff00852fda4..0xfffffff00852fdb8`, followed by a `+0x160`-style call at `0xfffffff00852fddc`). Any lock inside that path is taken twice on the same thread or on a not-yet-initialized table.
2. **Iterator-owned child used as `this`.** The shim took the child from `getNextObject`, released the iterator, and then passed the child to `setProperty`. `22H390`'s own `getNextObject` users release children explicitly at the API level (`IOObjectRelease` on the returned entry in `powerd`, `OSIterator::release` on the iterator), so a shim that drops the iterator and keeps the child depends on an ownership contract it never verified.
3. **Early-boot `metaCast` on a class list that is still being built** (`sAllClassesLock` at `0xfffffff008462344`'s path), during `AppleSmartBatteryManagerEmbedded` probe.

All three are silent-hang shaped, which matches `SMC started#####` with no panic.

### 2.4 `AppleBatteryAuth::start`: a safe place to publish static bank keys

`0xfffffff009482480`:

```text
0xfffffff009482480  pacibsp
0xfffffff009482484  sub  sp, sp, #0xc0
0xfffffff0094824ac  bl   OSMetaClass::OSMetaClass (0xfffffff008461ccc)
0xfffffff0094824b0  str  x0, [x19, #0x90]
0xfffffff0094824bc  bl   0xfffffff009482058          ; helper
0xfffffff0094824cc  bl   0xfffffff00853645c          ; helper -> [x19, #0xfc]
0xfffffff0094824fc  cbz  w0, 0xfffffff009482570      ; early failure branch
0xfffffff00948252c  ldr  x16, [x19]                  ; <-- HOOK (PackIndex)
0xfffffff009482550  add  x8, x16, #0x2a0
0xfffffff009482554  ldr  x9, [x16, #0x2a0]
0xfffffff009482558  mov  x0, x19 / mov w1, #0
0xfffffff009482568  blraa x9, x17                    ; registerService(0)
0xfffffff009482570  mov  x0, x19
0xfffffff009482574  bl   0xfffffff0094822bc          ; late helper
0xfffffff0094825a8  str  xzr, [x19, #0xfc]
0xfffffff0094825ac  <epilogue>
```

At the hook, `x19` is the fully constructed `AppleBatteryAuth` (its `OSMetaClass`, `[x19, #0x90]`, and the `0xfc` helper results are already stored), and `registerService` has not run yet. `setProperty` on `self` here is the same operation the existing `PackIndex` hook already performs successfully **[HW]** (Round 10: `PackIndex = 0` present on `AppleBatteryAuth`), so it is a proven-safe pattern on this object. There is no lock held at `0xfffffff00948252c` (no lock/unlock calls in `0xfffffff009482480..0xfffffff0094825bc`).

`AppleBatteryAuth`'s class size is `0x110` (record evidence), and its property table is its own `IORegistryEntry` table, so `setProperty` there does not touch `AppleSmartBattery`'s table.

### 2.5 What the deployed 126-word shim actually contains (the 2,105-record set)

Read from `patch-records/boot-kernel.json` (not re-disassembled; the patched kernelcache was not available):

- `asb-metaclass-ctor` `b30fbf97 -> d6c4a697`, `aba-metaclass-ctor` `ca7cbf97 -> ef31a797`: metaclass insert, identical in kind to the Round 7 records.
- `asb-start-id` `7f320479 -> ee30a717`: `ID=0`, `BankCount=1` on `AppleSmartBattery` after `super::start`.
- `aba-start-packindex` `700240f9 -> dd32a717`: this is **8 extra words** over the Round 6 shape (Round 6 was a bare `PackIndex` publish). Its evidence string says `Publish PackIndex=0, PackID=0, BankID=0, and initial BatteryData on AppleBatteryAuth before registerService(0)` and `Copies BatteryData from retained parent via getParentIterator(+0x168) + copyProperty(+0x138)`.
- `batterydata-virtualtemp` `965dc297 -> 79daa697`: evidence includes `gIOServicePlane global: 0xfffffff00a42b8c0` and `OSMetaClassBase::metaCast(const char*): 0xfffffff008462344`, i.e. the child-iterator mirror is in this build.

So the device that logged `bank[0] has no BatteryData property` **[LOG]** was running a build that *did* try to publish bank `BatteryData`, and it did not appear **[HW]** (Round 10 §2: `AppleBatteryAuth` has only `PackIndex = 0`). Two consistent readings: the mirror failed silently at runtime (no log line from the shim exists), or the deployed binary predates the records (the records file is dated 21:13 on boot day, and `boot-kernel-r8-2108-bak.json` exists beside it). The second is likely: Round 10's baseline was the 2,105-record set and the deploy at 21:12-21:13 moved both the kernelcache and the dylibs. Either way the observable is the same and the fix below does not depend on which reading is right.

### 2.6 Round 7 `SMC started` context

`SMC started` is not in `22H390` (no such string in the kernelcache) and does not come from the Liter8 battery shim. It is the last line seen on the console before the hang, i.e. a position marker for "the `AppleSmartBatteryManagerEmbedded` probe has not finished", from the SMC/`AppleSMC` side of the boot. Nothing in this slice moves that marker earlier or later; it is only useful as the hardware observation point (see §4).

---

## 3. Fix design (safe, minimal, deadlock-free)

Design goals, in order: (a) no change to the `AppleSmartBattery` `BatteryData` setter beyond the Round 6 mirror, (b) no child iterator, `metaCast` or cross-object `setProperty` from any locked or early-probe path, (c) every new call uses a vtable slot/PAC discriminator already proven in this resolver, (d) fail closed on any missing global or NULL.

### Fix A (required): keep the `AppleSmartBattery` hook at the Round 6 shape

Cave words `[74..106]` become the Round 6 34-word body: `getProperty(VirtualTemperature)` on `x20`, `OSDictionary::setObject` into `x19`, then tail-branch to `setProperty(AppleSmartBattery, BatteryData, x19)`. No `gIOServicePlane` load, no `getChildIterator`, no `metaCast`, no child `setProperty`, no iterator `release`. The recovery-side cave scan (`KernelHybridBatteryPackResolver.swift:532-556`) then sees exactly one external branch, as before.

Effect: `AppleSmartBattery` keeps its own `BatteryData` (with `VirtualTemperature`) and nothing else is touched from that setter.

### Fix B (required for the bank feature): publish static bank keys on `self` in `AppleBatteryAuth::start`

Extend the existing `abaStartShim` (`[66..73]`) with three more `setU32Prop`-style calls, using the same helper (`setProperty` at `+0xe0`, PAC `0x13f6`, `w3 = 32`) that already publishes `PackIndex`:

```text
; x19 = AppleBatteryAuth (self), x1 = inline key C string, x2 = value
; PackIndex = 0  (existing)
; PackID    = 0
; BankID    = 0
```

and one dictionary publish for `BatteryData`:

```text
; static, empty-but-typed bank dictionary, so consumers see a dictionary of the right kind
; x0 = self (x19), x1 = "BatteryData" OSSymbol global, x2 = a fresh OSDictionary
```

Rules that must hold in the emitted code (each is checkable in the cave):

1. Receiver is always `x19` (self). No other object is passed as `this` to any `blraa`.
2. No `getChildIterator`/`getParentIterator`/`getNextObject`/`metaCast`/`release` in the shim.
3. Every OSSymbol global load is NULL-checked before use (`cbz x1, skip`), as the current `batteryDataShim` already does for `VirtualTemperature`.
4. Any allocated object (the dictionary) is released after `setProperty` retains it, or `setProperty` ownership is verified and documented; the existing `setU32Prop` path passes a scalar, so a dictionary needs the explicit ownership decision.
5. Total shim stays within `maxShimWords` (256) with the exact emitted count asserted (`shimWordCount`), so the cave cannot reach `SkywalkSysctls` at `2560`.

If a *live* bank `BatteryData` (temperature, capacity, current) is wanted, the correct place is `AppleBatteryAuth`'s own property update path, not `AppleSmartBattery`'s setter. `AppleBatteryAuth` is an `IOService` with its own `setProperty` table; reading the parent's `BatteryData` once with a retained iterator inside `AppleBatteryAuth`'s own (unlocked) code, releasing the iterator before using the copy, and publishing on self is the R9 "Fix B" shape and is still valid. It must be done in a context where `x19` is a registered, retained object.

### Fix C (recommended): exact word count + `isUnclaimedCave`

Keep `shimWordCount` as the exact emitted count (done at `74186cc`) and have `resolvePaddingCave` verify the chosen cave is unclaimed for the whole emitted length, so a future growth fails closed instead of overlapping `SkywalkSysctls`.

### Fix D (documentation): stale evidence strings

At `74186cc` the two stale strings from Round 10 Finding 2 are **already fixed**: `KernelHybridBatteryPackResolver.swift:262` now reads `Publish ID=0 and BankCount=1 ...`, `:276` reads `Publish PackIndex=0 on AppleBatteryAuth before registerService(0).`, and `:290` reads `Mirror AppleSmartBattery's top-level VirtualTemperature into its BatteryData dictionary before publishing it.` No `BankID=0`, `PackID=0`, `getParentIterator` or `mirror BatteryData onto AppleSmartBatteryBank children` text remains at `HEAD` (they existed in `a0bf4a9`, the build the device ran). Action: none for `HEAD`; if the device is re-flashed, re-run `liter8 resolve --records-out` and confirm the evidence strings match the deployed cave.

---

## 4. Verification plan

| Check | Command / method | What it proves |
| --- | --- | --- |
| Record diff | `liter8 resolve kernel hybrid-battery-pack <22H390 kc> --json` before/after | only the intended hooks change; `asb-metaclass-ctor`/`aba-metaclass-ctor` unchanged |
| Static shim audit | count `blraa` whose receiver is not `x19` inside the cave | rule 1 of Fix B |
| Static iterator audit | count `getChildIterator`/`getParentIterator`/`getNextObject`/`metaCast`/`release` in the cave | must be 0 |
| Negative | shim word-count overrun; missing OSSymbol global | must throw, not overlap `SkywalkSysctls` at `2560` |
| Exact fixture | `make test-fixtures` with `LITER8_FIXTURE_ROOT` | full output hash for `22H390` |
| Hardware | boot `boot-hybrid-sep`, then `ioreg -w0 -r -n AppleBatteryAuth -l` and `log stream` filtered for `bank[0]` | `PackID`/`BankID`/`BatteryData` present, no `bank[0] has no BatteryData property`, no hang at `SMC started` |

**Not run:** hardware boot, any device-mutating command, `make test-fixtures` (not needed for a design slice), and re-disassembly of the deployed 2,105-record cave (patched kernelcache not available).

---

## 5. Open questions

1. Whether the deployed `AppleBatteryAuth` really lacks the Round 7 keys because the mirror failed or because the deployed kernelcache predates `boot-kernel.json`. Needs the booted kernelcache's SHA-256 against the records.
2. Whether `powerd` reads `BatteryData` from the *bank* entry or from `AppleSmartBatteryPack` for health. The disassembly shows the bank path is `_readPackAndBankBatteryData`/`_batteryBankDataForPack`, and pack health uses the pack-level dictionary, but a stack trace from the device would settle it.
3. Whether `setProperty` on `AppleBatteryAuth` before `registerService` is visible to `powerd` at its first poll: Round 10 shows `PackIndex` is, so `BatteryData` added at the same point should be too, but that is one observation, not proof for a dictionary-valued key.
4. Whether the `0xfffffff00852fd34` property-table path takes a lock at all (the function tail-dispatches without a visible `IOLock` call), which would downgrade mechanism 1 in §2.3. Needs a full disassembly of the table implementation.

`ISSUES`
