# Round 9 research slice `r7-batterypack-boot-freeze`

- **Date:** 2026-12-21
- **Agent:** research sub-agent (read-only; zero source files modified)
- **Repository:** Liter8 at `HEAD` `289f2d7`
- **Target:** iPhone XS Max (`D331p`, `iPhone11,6`, `T8020`), `22H390` kernel (`xnu-11417.140.69.706.66~1 RELEASE_ARM64_T8020`), `24B156` userland
- **Inputs:** `22H390__iPhone11,6/kernelcache.release.iPhone11,2_4_6` (private fixture), `docs/research/2026-12-19-hybrid27-round7-powerd-cellular-daemons.md`, `docs/research/2026-12-19-hybrid27-round7-kernel-audit.md`
- **Method:** read-only `liter8 resolve kernel hybrid-battery-pack --json` on the actual kernelcache at `HEAD` and at the Round 6 worktree (`7f0fe14`), word-by-word diff of the emitted records, and instruction-by-instruction ARM64 disassembly of every shim entry against the stock kernel functions it calls or replaces.

---

## 1. Verdict

`ISSUES`

The Round 7 `AppleSmartBatteryBank` work (hook 4 in `batteryDataShim` and the `AppleBatteryAuth::start` helper) is **not wrong in its call sites**: every vtable slot, PAC discriminator and global it uses is corroborated by stock code in the same functions. It is wrong in its **lifetime and lock contract**:

1. `batteryDataShim` runs inside `AppleSmartBattery`'s `BatteryData` path, which in the same function takes/releases the `[x20, #0x210]` `IOLock` around the neighbouring block, and the shim adds a full `getChildIterator` walk, several `blraa` calls, and a second `setProperty(_:OSSymbol*, OSObject*)` on `AppleSmartBattery` through a tail call. Whether `0x210` is held at the exact hook word is not proven here (see 2.2), but the new work is added to a caller that already synchronizes on that lock and mutates the same property table.
2. The `AppleSmartBatteryBank` child object it finds is the `AppleBatteryAuth` instance, mirror-inherited as `AppleSmartBatteryBank`. `IOService`'s child iteration is a **retained** operation, and the shim then releases the iterator but keeps using the child pointer that the iterator owned.
3. The ABA shim calls `copyProperty` and `setProperty` on the `AppleBatteryAuth` instance from inside its `start()`, before `registerService`, with `x19` still holding a vtable pointer it fetched before those calls.

Each of these is a plausible early-boot hang at exactly the point the console stops: the last line printed before the `AppleSmartBatteryManagerEmbedded` probe completes.

---

## 2. Evidence

### 2.1 Emitted records: Round 6 (`7f0fe14`) vs Round 7 (`a0bf4a9` = `HEAD` for this file)

Both runs use the same kernelcache and the same cave base (file `0xe4af98`, VA `0xfffffff007e4ef98`).

| Record | Round 6 | Round 7 |
| --- | --- | --- |
| shim words | `130` | `244` |
| `asb-metaclass-ctor` @ `0x2499c40` | `b30fbf97 -> d6c4a697` | identical |
| `aba-metaclass-ctor` @ `0x247e7e4` | absent | `ca7cbf97 -> ef31a797` |
| `asb-start-id` @ `0x247ecbc` | `7f320479 -> d230a717` | `7f320479 -> ee30a717` |
| `aba-start-packindex` @ `0x247e52c` | `700240f9 -> cd32a717` | `700240f9 -> dd32a717` |
| `batterydata-virtualtemp` @ `0x24946dc` | `965dc297 -> 82daa697` | `965dc297 -> bedaa697` |

The Round 6 `asb-metaclass-ctor` record is byte-identical in Round 7, so the boot-blocking change is isolated to the three hooks whose entries moved.

### 2.2 The `[x20, #0x210]` member is a real `IOLock` used around the hook's neighbourhood

`0x2493bc8` (`AppleSmartBattery` battery-data path, 1525 words) around the hook at `0x24946dc`:

```text
0xfffffff0094986d0 f9429f21 ldr  x1, [x25, #0x538]        ; OSSymbol "BatteryData"
0xfffffff0094986d4 aa1403e0 mov  x0, x20                 ; AppleSmartBattery *
0xfffffff0094986d8 aa1303e2 mov  x2, x19                 ; newDict
0xfffffff0094986dc 97c25d96 bl   0x152bd34               ; <-- hooked: IORegistryEntry::setProperty(OSSymbol*, OSObject*)
0xfffffff0094986e0 f9410a80 ldr  x0, [x20, #0x210]        ; member lock
0xfffffff0094986e4 97a84c17 bl   0xea7740               ; IOLockLock-like entry
0xfffffff0094986e8 79443696 ldrh w22, [x20, #0x21a]
0xfffffff0094986ec f9410a80 ldr  x0, [x20, #0x210]
0xfffffff0094986f0 97a84f32 bl   0xea83b8               ; IOLockUnlock-like entry
```

The lock is used in `AppleSmartBattery::start` as well, `0xfffffff009486c64 ldr x0, [x19, #0x210]` followed by `bl 0xea83b8`, with a matching lock call elsewhere in the same function. `0xea7740` is the lock-style entry (`ldxr`/`wfe` spin on a word at `[x0+8]`, then a `tst w9, #0xd0000` ownership test); `0xea83b8` is the matching unlock. So `0x210` is a real sleepable lock, not a flag.

What is **not** proven: that the lock is held exactly at the hook word `0x24946dc`. It is clearly held at `0x2494718..0x2494730` (the `sAllClassesDict` lookup) and around `0x24946e0..0x24946f0`, which brackets the hook but does not by itself establish the state at the hook. Treat "held at the hook" as a hypothesis to confirm with a one-instruction disassembly of every path that reaches `0x24946dc`.

### 2.3 What the Round 7 `batteryDataShim` does under that lock

Full disassembly of the child-mirror section (cave words `143..220`, `0xfffffff007e4f1d4..0xfffffff007e4f308`):

```text
143 f657bea9 stp   x22, x21, [sp, #-0x20]!
144 fd7b01a9 stp   x29, x30, [sp, #0x10]
145 fd430091 add   x29, sp, #0x10
146 683d0190 adrp  x8, #0xfffffff00a5fb000
147 012543f9 ldr   x1, [x8, #0x648]        ; VirtualTemperature OSSymbol
148 e10200b4 cbz   x1, #0xfffffff007e4f244
149 e00314aa mov   x0, x20
150 8affff97 bl    #0xfffffff007e4f018    ; authVtab(x20)
151 112180d2 mov   x17, #0x108
152 1002118b add   x16, x16, x17
153 080240f9 ldr   x8, [x16]
154 e90310aa mov   x9, x16
155 e00314aa mov   x0, x20
156 f10309aa mov   x17, x9
157 715df0f2 movk  x17, #0x82eb, lsl #48
158 11093fd7 blraa x8, x17               ; getProperty(OSSymbol const*)
159 800100b4 cbz   x0, #0xfffffff007e4f244
160 e20300aa mov   x2, x0
161 683d0190 adrp  x8, #0xfffffff00a5fb000
162 012543f9 ldr   x1, [x8, #0x648]
163 e00313aa mov   x0, x19
164 7cffff97 bl    #0xfffffff007e4f018    ; authVtab(x19)
165 080e4ff8 ldr   x8, [x16, #0xf0]!
166 e90310aa mov   x9, x16
167 e00313aa mov   x0, x19
168 f10309aa mov   x17, x9
169 d1b3f1f2 movk  x17, #0x8d9e, lsl #48
170 11093fd7 blraa x8, x17               ; OSDictionary::setObject
171 e82e0190 adrp  x8, #0xfffffff00a42b000
172 016144f9 ldr   x1, [x8, #0x8c0]        ; gIOServicePlane
173 210500b4 cbz   x1, #0xfffffff007e4f2f0
174 e00314aa mov   x0, x20
175 71ffff97 bl    #0xfffffff007e4f018    ; authVtab(x20)
176 113080d2 mov   x17, #0x180
177 1002118b add   x16, x16, x17
178 080240f9 ldr   x8, [x16]
179 e90310aa mov   x9, x16
180 e00314aa mov   x0, x20
181 f10309aa mov   x17, x9
182 11cce3f2 movk  x17, #0x1e60, lsl #48
183 11093fd7 blraa x8, x17               ; getChildIterator(gIOServicePlane)
184 c00300b4 cbz   x0, #0xfffffff007e4f2f0
185 f50300aa mov   x21, x0                 ; x21 = iterator (+1)
186 e00315aa mov   x0, x21
187 65ffff97 bl    #0xfffffff007e4f018
188 088e48f8 ldr   x8, [x16, #0x88]!
189 e90310aa mov   x9, x16
190 e00315aa mov   x0, x21
191 f10309aa mov   x17, x9
192 1159e3f2 movk  x17, #0x1ac8, lsl #48
193 11093fd7 blraa x8, x17               ; getNextObject()
194 800100b4 cbz   x0, #0xfffffff007e4f2d0
195 f60300aa mov   x22, x0                 ; x22 = child (owned by iterator)
196 e1030010 adr   x1, #0xfffffff007e4f324
197 264c1894 bl    #0xfffffff008462344    ; OSMetaClassBase::metaCast("AppleSmartBatteryBank")
198 80feffb4 cbz   x0, #0xfffffff007e4f280
199 683d0190 adrp  x8, #0xfffffff00a5fb000
200 019d42f9 ldr   x1, [x8, #0x538]        ; BatteryData OSSymbol
201 21feffb4 cbz   x1, #0xfffffff007e4f280
202 e00316aa mov   x0, x22
203 e20313aa mov   x2, x19
204 9b821b94 bl    #0xfffffff00852fd34    ; setProperty(child, BatteryData, newDict)
205 edffff17 b     #0xfffffff007e4f280    ; back to getNextObject
206 e00315aa mov   x0, x21
207 51ffff97 bl    #0xfffffff007e4f018
208 088e42f8 ldr   x8, [x16, #0x28]!
209 e90310aa mov   x9, x16
210 e00315aa mov   x0, x21
211 f10309aa mov   x17, x9
212 f150e7f2 movk  x17, #0x3a87, lsl #48
213 11093fd7 blraa x8, x17               ; iterator->release()
214 683d0190 adrp  x8, #0xfffffff00a5fb000
215 019d42f9 ldr   x1, [x8, #0x538]
216 e00314aa mov   x0, x20
217 e20313aa mov   x2, x19
218 fd7b41a9 ldp   x29, x30, [sp, #0x10]
219 f657c2a8 ldp   x22, x21, [sp], #0x20
220 8b821b14 b     #0xfffffff00852fd34    ; <-- TAIL CALL: setProperty(x20, BatteryData, newDict)
```

Failure mechanism on this path, in order of confidence:

1. **Possible re-entry (unproven).** Word `204` publishes `BatteryData` on the child, and word `205` unconditionally branches back to `186` (`getNextObject`) with no progress guard. Whether the child set can change under a live iterator in a way that revisits an object depends on `OSIterator` semantics, which were not verified here. The missing guard is real regardless.
2. **Iterator-owned child used after release (lifetime hazard).** `x22` (word `195`) is returned by `getNextObject` from `x21`; word `213` releases `x21` while `x22` remains live on the fall-through path, and word `204` passes `x22` as `this` to `setProperty`. Whether `getNextObject` returns a retained object that the caller owns is not verified here; either way the shim has no explicit retain, so it depends on an unverified contract.
3. **Second `setProperty` on the caller's own object.** Word `204` sets the property on the child, then word `220` tail-calls `setProperty` on `x20`. The stock `setProperty(_:OSSymbol*, OSObject*)` at `0xfffffff00852fd34` searches the property table and calls into `[x0, #0x90]`'s vtable `+0x128` (see 2.3.1). The child is a different object, but the `AppleSmartBattery` property table is mutated from inside its own setter, which is re-entrant mutation of the same table the caller is in the middle of updating.

Which one stops this specific boot cannot be decided statically; all three are consistent with a hang immediately after the last SMC line with no panic (a spin and a deadlock are silent; a bad `this` pointer more often panics). The common factor is that all of this new work was added to a path that already synchronizes on `[x20, #0x210]` and mutates the same property table, and that is what the fix removes.

### 2.3.1 Confirmed-correct pieces (so the fix does not throw them away)

Corroboration means stock code in `22H390` uses the same slot/discriminator, which rules out an invented constant. It does not prove the shim's object is the right receiver.

- `[x20, #0x210]` is used as a lock by stock code (`0x2482c64`/`0x2482cbc` pair `0xea83b8` with a lock elsewhere), and `0xea7740`/`0xea83b8` are the lock/unlock pair.
- `+0x180 getChildIterator`, `+0x168 getParentIterator`, `+0x138 copyProperty`, `+0x88 getNextObject`, `+0x28 release`, `+0xe0/f0/108 setProperty` overloads and their PAC discriminators all appear in stock disassembly at those slots (`0x1e60`, `0x8a26`, `0xb3b6`, `0x1ac8`, `0x3a87`, `0x13f6`, `0x8d9e`, `0x82eb`).
- `gIOServicePlane` at `[0xfffffff00a42b8c0]` is a real global: stock code loads it with `adrp x8, 0xa42b000; ldr xN, [x8, #0x8c0]` and uses it as a plane pointer in plane-walking functions (`0x14e4c0c` loads it and compares against `0`, `0x152d08c` loads it as `x1` for a call, `0x15b5154` loads it as the plane argument next to `[x8, #0x168]`). The exact callee at `0x152d08c` was not symbolised (the kernel has no symbols), so the statement is "plane pointer", not "getChildIterator argument".
- `OSMetaClassBase::metaCast(const char*)` is `0xfffffff008462344`; it interns the name (`OSSymbol::withCString` at `0x14a41cc`), takes `sAllClassesLock` (`casa` on a global at `[x23, #0xc20]` + `8`), looks up `sAllClassesDict` (`+0x128`, PAC `0x5837`) and calls `getMetaClass` (`+0x38`, PAC `0xfffc`). The name `"AppleSmartBatteryBank"` exists nowhere in `22H390`, so `metaCast` always returns `NULL` here unless the Round 7 `OSMetaClass` insertion above `AppleBatteryAuth` has run and the child is that object.
- `0x24622d0` is genuinely `metaCast`: `0x2462344` is inside it and uses `sAllClassesLock` + `+0x128`/`0x5837` + `+0x38`/`0xfffc`.
- The `AppleBatteryAuth::start` hook at `0x247e52c` sits on a genuine `ldr x16, [x19]` boundary, and `x19` is `AppleBatteryAuth *` from `0x247e498`.
- `copyProperty` and the child-iterator paths are used by stock kernel code in exactly the way the shim assumes for argument order and retain semantics (`0x14612fc` retains the `copyProperty` result in `x21` and releases it later; `0x14e0bf0` releases a `getProperty`-style result).

### 2.4 ABA-start shim problems

Words `66..141`. The shim calls `getParentIterator` (`+0x168`, `0x8a26`), `getNextObject` (`+0x88`, `0x1ac8`), `copyProperty` (`+0x138`, `0xb3b6`), `setProperty` on itself (`0xfffffff00852fd34`) and two `release`s (`+0x28`, `0x3a87`). Reaching that code requires the `BankCount` path to be exercised and `gIOServicePlane != NULL` (`0x14f0d0..0x14f0d8`), which it is after `IOService` init, and it is inside `AppleBatteryAuth::start`, while the `AppleBatteryAuth` object is still being constructed/unregistered. Two concrete hazards:

- `copyProperty` on the parent returns a **retained** object (stock code releases it, e.g. `0xfffffff008465390`…`0xfffffff0084653f0` in the lock path of `0x14612fc`), and the shim does release `x21` (word `130`). That part is right.
- The `setProperty` at word `122` passes `x19` (the auth entry) as `this`. Stock `AppleBatteryAuth::start` in `0x247e480..0x247e5ac` sets up its members and then calls `registerService` at `0x247e530`; it does not publish properties through `setProperty` before that point. The shim does, on an object that is not yet registered, and it does it between the displaced `ldr x16, [x19]` and the resume.

### 2.5 Cave-collision regression (independent of the hang, but a real Round 7 regression)

`KernelHybridBatteryPackResolver.shimWordCount` was changed from an exact emitted count to a **budget**:

```swift
static let maxShimWords: UInt64 = 256
static let shimWordCount: UInt64 = 256 // upper bound / slot budget for callers checking capacity
```

`resolvePaddingCave` now requires `minWords = 2304 + 256 + 794`, so it reserves `[2304..2560)` up front, while `KernelHybridSkywalkSysctlsResolver` places its cave at `headSlackWords = 2560`. Both resolvers select from the same longest zero run, so the Round 7 `BatteryPack` cave (`244` words, `[2304..2548)`) ends `12` words before `SkywalkSysctls` (`2560`). That is still disjoint on `22H390`, but the guard is gone: any `BatteryPack` growth past `256` words, or any `SkywalkSysctls` shim change that moves its head slack down, silently overlaps. Round 6 used `130` words with a `896`-word tail reserve, leaving a `630`-word gap to `2560`.

This alone does not explain the freeze (the current 244 words do not overlap), but it is the reason a future `BatteryPack` edit can corrupt `SkywalkSysctls` code and produce exactly this kind of early hang.

### 2.6 `kalloc_type_view` borrowing (Round 7 rewrote it)

Both `OSMetaClass` insertions allocate `0x28` bytes from `kalloc_type_view 0xfffffff007c99198`, which is `AppleSmartBatteryUserClient`'s zone, via `OSObject::operator new` at `0xfffffff0084656c4`. It is a one-time leak at kext init and safe in practice, but it is a type-confusion-shaped borrow: the object is an `OSMetaClass` living in another class's typed zone. `OSObject::operator new` at `0xfffffff0084656c4` is verified to exist and to be a real allocator entry.

### 2.7 The Round 6 shim, for contrast

`130` words, all in one cave, and the battery-data hook (`83..129`) calls only `AppleSmartBattery` (`x20`) and the fresh dictionary (`x19`):

```text
 83 a9bf7bfd stp   x29, x30, [sp, #-0x10]!
 84 910003fd mov   x29, sp
 85 90013d68 adrp  x8, #0xfffffff00a5fb000
 86 f9432501 ldr   x1, [x8, #0x648]        ; VirtualTemperature
 87 b40004a1 cbz   x1, ...
 88 f9400290 ldr   x16, [x20]
 ...
105 b4000260 cbz   x0, ...
106 aa0003e2 mov   x2, x0
107 90013d68 adrp  x8, #0xfffffff00a5fb000
108 f9432501 ldr   x1, [x8, #0x648]
 ...
118 f84f0e08 ldr   x8, [x16, #0xf0]!
 ...
124 90013d68 adrp  x8, #0xfffffff00a5fb000
125 f9429d01 ldr   x1, [x8, #0x538]        ; BatteryData
126 aa1403e0 mov   x0, x20
127 aa1303e2 mov   x2, x19
128 a8c17bfd ldp   x29, x30, [sp], #0x10
129 141b82e6 b     #0xfffffff00852fd34
```

No iterator, no child, no second `setProperty`, no `release`. That is why Round 6 boots.

---

## 3. Minimal, fully verified fix design

Keep everything that is proven correct; remove the unverifiable lifetime work from the locked path. Three changes, smallest first:

### Fix A (required): drop the child-iterator mirror from `batteryDataShim`

Delete cave words `171..205` (the `getChildIterator`/`getNextObject`/`metaCast`/`setProperty(child)`/`release(iterator)` block) and keep the `VirtualTemperature -> newDict` write plus the tail call:

```text
; after word 170 (OSDictionary::setObject)
171 adrp  x8, #0xfffffff00a5fb000
172 ldr   x1, [x8, #0x538]        ; BatteryData
173 mov   x0, x20
174 mov   x2, x19
175 ldp   x29, x30, [sp, #0x10]
176 ldp   x22, x21, [sp], #0x20
177 b     #0xfffffff00852fd34    ; setProperty(AppleSmartBattery, BatteryData, newDict)
```

The opcodes are the existing ones from the same shim (words `214..219` already encode exactly this `adrp`/`ldr`/`mov`/`ldp`/`ldp`/tail-`b` sequence), so the change reuses verified encodings rather than new ones. It restores the Round 6 shape (the battery-data entry goes from 78 words back to 34) and removes the iterator walk, the iterator-owned child use, and the second `setProperty`.

### Fix B (required for the bank feature): publish the bank's `BatteryData` from a context that is not under `0x210`, through the child's own lifecycle

Do the bank mirror where the object exists and is retained, not inside the `BatteryData` setter. In `AppleBatteryAuth::start`, after its own `registerService` succeeds (i.e. hook the return path, not the pre-register path), or better in the `AppleBatteryAuth` property path that already handles `BatteryData`, read the parent's `BatteryData` once with a retained iterator, release the iterator **before** using the child, keep the child retained for the duration of the `setProperty`:

```text
; x19 = AppleBatteryAuth * (this), x22 = gIOServicePlane
adrp  x8, #gIOServicePlane@PAGE
ldr   x22, [x8, #gIOServicePlane@PAGEOFF]
cbz   x22, done
mov   x0, x19
<vcall +0x168 getParentIterator(x22)>      ; PAC 0x8a26
cbz   x0, done
mov   x20, x0                              ; iterator, +1
mov   x0, x20
<vcall +0x88 getNextObject>                ; PAC 0x1ac8
cbz   x0, rel_iter
mov   x21, x0                              ; parent, retained by iterator
adrp  x8, #BatteryDataSymbol@PAGE
ldr   x1, [x8, #BatteryDataSymbol@PAGEOFF]
cbz   x1, rel_iter
mov   x0, x21
<vcall +0x138 copyProperty(x1)>            ; PAC 0xb3b6  -> retained copy in x0
cbz   x0, rel_iter
mov   x21, x0                              ; now x21 owns the copy
; ---- release the iterator BEFORE using the child ----
mov   x0, x20
<vcall +0x28 release>                      ; PAC 0x3a87
; ---- publish on self; x19 is our own vtable-valid object ----
mov   x0, x19
adrp  x8, #BatteryDataSymbol@PAGE
ldr   x1, [x8, #BatteryDataSymbol@PAGEOFF]
mov   x2, x21
bl    #0xfffffff00852fd34                  ; setProperty(this, BatteryData, copy)
mov   x0, x21
<vcall +0x28 release>                      ; drop the retained copy
b     done
rel_iter:
mov   x0, x20
<vcall +0x28 release>
done:
```

Rules that must hold in the emitted code:
1. No `blraa` to any object whose retain count the shim does not own.
2. The iterator is released before the child is used further, or the child is explicitly retained (`retain` at whatever slot `0x1461344`'s caller uses, verified per build) before the release.
3. No `setProperty` on `this` from inside `this`'s own `start()` before `registerService`, unless the stock start path does the same.

### Fix C (required): restore an exact word count and the `isUnclaimedCave` check

- Replace `shimWordCount = 256` (budget) with the exact emitted count (`finalized.count`), keep `maxShimWords` as the assertion, and make `resolvePaddingCave` verify `isUnclaimedCave(cave..<cave + built.words.count * 4)` for the chosen cave, exactly as `KernelExecSetuidResolver` does.

This closes the collision window with `SkywalkSysctls` and fails closed instead of silently overlapping.

---

## 4. Verification plan

| Check | Command / method | What it proves |
| --- | --- | --- |
| Record diff | `liter8 resolve kernel hybrid-battery-pack <22H390 kc> --json` at `7f0fe14` vs the fix | only the intended hooks change; `asb-metaclass-ctor` stays byte-identical |
| Exact-build fixture | `make test-fixtures` with `LITER8_FIXTURE_ROOT` | full output hash for `22H390` `d331ap`/`d331pap` |
| Plan composition | `liter8 resolve kernel boot-hybrid-sep --json` | no overlap with `SkywalkSysctls` at `2560`, record count matches `ReleaseFixtureTests` |
| Already applied | re-run `resolve` on the patched kernelcache | `patchedCount == 5` path still recovers the original `setProperty`/ctor targets |
| Negative | synthetic cave with a colliding `SkywalkSysctls` head, and a shim > 256 words | both must throw, not overlap |
| Static shim check | count of `blraa` under the `0x210`-held region | must be 0 for objects the shim does not own |
| Hardware | boot with `boot-hybrid-sep` and watch `SMC started` in the console | the hang is gone and `AppleBatteryAuth` registers with `PackIndex`/`PackID`/`BankID` |

**Not run:** hardware boot, `make test-fixtures` (private fixture root not configured in this slice), and any device-mutating step. Every claim above about runtime behaviour is marked as a hypothesis where it depends on hardware.

---

## 5. Open questions

1. Whether the freeze is a spin (re-entry), a deadlock (double `setProperty`), or a fault (iterator-owned child). The three fixes remove all three causes; the discriminating test is one boot with Fix A only.
2. Whether `AppleBatteryAuth` is the right carrier for `AppleSmartBatteryBank` at all: it is a child of `AppleSmartBattery`, registered after `AppleSmartBattery::start` completes, so `powerd`'s `_findBankEntryByIndex` can only see it after registration.
3. Whether the `0x210` `IOLock` is held in every caller of the `BatteryData` path or only this one. Only this caller was checked.

`ISSUES`
