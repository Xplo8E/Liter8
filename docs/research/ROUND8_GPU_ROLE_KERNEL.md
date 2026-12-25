# Round 8: Kernel-side GPU role validation (`22H390` vs `24B156`)

Date: 2026-12-21
Target: A12 device booting `24B156` userland on the `22H390` kernel (hybrid)
Scope: read-only. No device writes, no code changes, no daemon restarts. Kernel
disassembly on host against locally held kernelcaches; one read-only pull of
`runningboardd` and the dyld shared cache from the device.

Inputs (Apple binaries, not committed, not reproduced here):

| Input | Source |
| --- | --- |
| `22H390` kernelcache (`iPhone11` slice) | local firmware-research tree |
| `24B156` kernelcache (`iPhone12` slice) | local firmware-research tree |
| `runningboardd` (`24B156`) | pulled read-only from the device |

Tooling: `ipsw img4 im4p extract` (LZFSE), `ipsw kernel syscall`, `ipsw macho disass`,
`ipsw dyld info/extract`, `otool`, plus small host scripts that decode `ADRP+ADD`
references and `LC_FILESET_ENTRY` kext ranges.

---

## 1. Verdict

1. **The hypothesis is confirmed, with one correction.** The `22H390` kernel's
   `setpriority` GPU case accepts **only role `1` (allow) and role `2` (deny)**, and
   rejects everything else with `EINVAL`. `24B156` accepts **roles `0..7`** and gates
   the GPU case behind `com.apple.private.set-gpu-role`. The difference is a
   three-instruction role test in `22H390` versus a one-instruction range test plus
   an entitlement lookup in `24B156`, in the *same* function.
2. **"`22H390` lacks the Darwin-role validation" is wrong**; `22H390` has *stricter*
   validation. Both kernels share the same role-to-priority table and the same
   "background role" mask. Only the accepted role set and the entitlement check
   differ.
3. **`com.apple.private.set-gpu-role` is a `24B156`-only gate in the XNU
   `setpriority` path.** `22H390` consults no GPU-role entitlement at all for this
   case (it does check `set-game-mode` and `set-carplay-mode` for other `which`
   values).
4. **Patch verdict: a semantic patch is defensible but it is a policy change, not an
   ABI fix, and it is not the minimal fix.** See §7 for what it would weaken and
   what a faithful version would have to touch.
5. **The pipeline-failure hypothesis (C2) is not disproven here** (no usable log
   store in this environment), but the abort code itself argues against it as the
   primary cause. See §6.

---

## 2. Where the code is

Both kernelcaches are `MH_FILESET` with `LC_FILESET_ENTRY` kexts. The kernel slice is
the `com.apple.kernel` fileset entry; the syscall table (`ipsw kernel syscall`) gives
the handler addresses directly:

| Build | `setpriority` (syscall 96) | `getpriority` (syscall 100) |
| --- | --- | --- |
| `22H390` | `0xfffffff008335550` | `0xfffffff008334f60` |
| `24B156` | `0xfffffff00a716eb0` | `0xfffffff00a71673c` |

Both handlers dispatch `which` through a jump table and share this shape:

- read the pid from the user argument block (`[x1+8]`), reject a negative pid;
- `proc_find` / `proc_task` on the target, with a credential comparison before
  anything is changed;
- `switch (which)` into per-case handlers;
- return `0`, or an errno (`0x16` = `EINVAL`, `0x2d` = `EPERM`, `0x5a` = internal
  sentinel meaning "not applicable", converted to success with `*prio = -2`).

In `22H390` the GPU case is `which == 5` and starts at `0xfffffff0083356c8`
(`cmp w8, #0x4` / `cmp w8, #0x5`). In `24B156` the same case is reached through jump
table index `7` (target `0xfffffff00a717128`).

---

## 3. `22H390`: the GPU role test

Relevant sequence (kernel `__TEXT_EXEC.__text`, `22H390`):

```asm
0xfffffff0083356f4:  ldr  w24, [x8, #0x10]        ; role = uap->prio
...
0xfffffff008335744:  cmp  w24, #0x2
0xfffffff008335748:  b.eq 0xfffffff008335c00
0xfffffff00833574c:  cmp  w24, #0x1
0xfffffff008335750:  b.ne 0xfffffff008335c28
0xfffffff008335754:  mov  w1, #0x0
0xfffffff008335758:  b    0xfffffff008335c04
0xfffffff008335c00:  mov  w1, #0x1
0xfffffff008335c04:  ...
                     bl   0xfffffff007ee2618     ; set darwin "background" state
0xfffffff008335c28:  mov  w23, #0x16             ; EINVAL
```

So the accepted set is exactly `{1, 2}` and the value passed on is a single boolean:
role `1` -> `0`, role `2` -> `1`. The callee (`0xfffffff007ee2618`) folds that boolean
into the process policy word:

```asm
0xfffffff007ee2650:  ldr  w9, [x0, #0x3f0]
0xfffffff007ee2654:  bfi  w9, w8, #0x4, #0x1      ; bit 4 = darwin background
0xfffffff007ee2658:  str  w9, [x0, #0x3f0]
```

The sibling helper for the other direction (`0xfffffff007ee26c4`) sets
`0x40000000` (bit 30) of the same word when the role is "background".

**No entitlement is consulted in this case.** The two entitlement calls inside the
handler are for other `which` values: `0xfffffff008335618` ->
`com.apple.private.set-carplay-mode`, `0xfffffff008335970` ->
`com.apple.private.set-game-mode`.

---

## 4. `24B156`: range test plus entitlement

Same function, GPU case (jump-table index `7`, `0xfffffff00a717128`):

```asm
0xfffffff00a71723c:  ldr   x8, [x8, #0x988]
0xfffffff00a717240:  ldr   x8, [x8, #0x1c8]
0xfffffff00a717244:  adrp  x1, 0xfffffff00708d000
0xfffffff00a717248:  add   x1, x1, #0x928        ; "com.apple.private.set-gpu-role"
0xfffffff00a717250:  blraa x8, x17              ; entitlement check
0xfffffff00a717254:  cbz   w0, 0xfffffff00a717590
...
0xfffffff00a7175c8:  cmp   w23, #0x7             ; role = uap->prio
0xfffffff00a7175cc:  b.hi  0xfffffff00a7176b4
0xfffffff00a7175d0:  add   x8, x20, #0x768
0xfffffff00a7175e4:  bl    0xfffffff00a253df8     ; store role byte at [proc+0x3f1]
0xfffffff00a7176b4:  mov   w24, #0x16            ; EINVAL
```

Two independent gates: the caller must hold
`com.apple.private.set-gpu-role`, **and** the role must be `<= 7`. Roles `8+` are
`EINVAL` in `24B156` too.

The other entitlement call sites in the same handler are
`com.apple.private.runaway-mitigation` (`0xfffffff00a717040`),
`com.apple.private.set-game-mode` (`0xfffffff00a717188`) and
`com.apple.private.set-carplay-mode` (`0xfffffff00a717358`).

---

## 5. Side-by-side

| Property | `22H390` | `24B156` |
| --- | --- | --- |
| GPU case | `which == 5` | jump-table index `7` |
| Accepted roles | `{1, 2}` | `{0..7}` |
| GPU-role entitlement | not consulted | `com.apple.private.set-gpu-role` |
| Role-to-priority table | `0xfffffff007010f54` = `[0,1,7,6,2,5,8,1,4,0]` | `0xfffffff007010764` = `[0,1,7,6,2,5,8,9,1,4]` |
| "Background role" mask | `mov w9, #0x16` / `tst` at `0xfffffff008335aac` | `mov w9, #0x16` / `tst` at `0xfffffff00a717620` |
| Role stored as | bit 4 / bit 30 of the word at `[proc+0x3f0]` | byte at `[proc+0x3f1]` |

The tables are identical except index `7` (`1` vs `9`); both kernels treat roles
`1, 2, 4` as "background" for priority purposes.

Reading of the live symptom: `runningboardd` maps a foreground GPU role to `3`, `6`
or `7` and a background/deny role to `2`. On `22H390`, `2` is accepted (and sets the
background bit), while `3/6/7` are rejected with `EINVAL` and leave the process in
its previous state. That is exactly the observed `1490` successes for `"Denys"` and
`1717` `EINVAL`s for `"Backgrounds"`, `"UserInteractives"` and
`"UserInteractiveFocals"`, and explains why the deny state survives unlock.

---

## 6. Mechanism chain and the alternative hypothesis

Chain, with the evidence level of each link:

| Link | Evidence |
| --- | --- |
| `runningboardd` holds both `com.apple.private.set-gpu-role` and `com.apple.private.kernel.setpriority-darwin-role` | **verified** from the device binary's entitlements |
| `RunningBoard` applies roles via `RBProcess _lock_applyRole` / `_lock_applyGPU`, `RBXNUWrapper setGPURole:forPid:`, importing `_setpriority` and `_IOGPUDeviceSetAppGPURole` | **verified** in the shared-cache image |
| The XNU path rejects roles `3/6/7` with `EINVAL` on `22H390` | **verified** statically (§3) and consistent with the log tally |
| `IOGPUDeviceSetAppGPURole` is a separate IOKit scalar method (`selector 0x21`, structure input `{pid, role}`) that also carries the role number | **verified** that it exists and takes the role; **not verified** which of the two paths returns the error seen in the log, or which one gates Metal submission |
| The Metal abort `kIOGPUCommandBufferCallbackErrorBackgroundExecutionNotPermitted` is produced because the submitting process is in the deny state | **plausible**, not proven here |

The abort code itself is the strongest single piece of evidence for the role
mechanism: it is specifically "background execution not permitted", not a resource
or input error.

**C2 (missing A12 QuartzCore pipelines).** I could not re-measure the log
correlation: this environment's device has no `log` binary and no readable unified
log store, so the `859` pipeline failures vs `5231` aborts tally from
`ROUND8_PHOTOS_THUMBNAILS.md` could only be reused, not re-derived. What can be said
from the record:

- A missing render pipeline fails at pipeline-compile or draw-setup time. It does
  not normally produce the *background execution* callback code; a nil texture or
  invalid argument surfaces as `kIOGPUCommandBufferCallbackErrorInvalidResource` /
  `InvalidInput`.
- The tally already shows far more aborts than pipeline failures, and only `81` of
  `121` abort bursts were preceded within 2 s by a failed role request, so neither
  hypothesis explains 100%.
- C2 remains a plausible *secondary* cause of black output that would survive a
  role fix.

Status: **unverified**, with the discriminating test in §8.

---

## 7. Is a semantic kernel patch legitimate?

### What the patch would actually be

The minimal change is not one instruction. A faithful port of `24B156` semantics
needs:

1. the role test at `0xfffffff008335744..0xfffffff008335750` replaced by a range
   test (`<= 7`) plus a role-to-boolean computation, i.e. `w1 = (role & 0x16) != 0`
   to match the background mask both kernels already use;
2. table index `7` at `0xfffffff007010f54` corrected from `1` to `9` if the priority
   value is to match `24B156`;
3. optionally the `com.apple.private.set-gpu-role` check, which is a call into an
   entitlement lookup, not a constant compare; this needs a code cave and a branch,
   and it changes behaviour for every self-caller (today any process may ask for
   role `1` or `2` on itself).

### What it would weaken

- **It widens an authorization range.** Today the only non-deny role reachable is
  `1` (allow). After the patch, `0, 3, 4, 5, 6, 7` also become reachable.
- **Capability impact is small but not zero.** For a self-caller the *effect* of
  roles `6/7` equals role `1` (allow), which is already permitted, so the widening
  adds no new GPU capability for that caller; role `3` maps to the same background
  state as role `2`. The new part is the priority value fed to the policy call
  (`0xfffffff007ee47fc`, policy `0x2a`), where role `6` yields `8` instead of `1`.
  That is a scheduling-class change, not a memory or code-execution permission.
- **Without the entitlement gate**, any process that already passes the credential
  check in `setpriority` could select the new roles directly, and would bypass
  `runningboardd`'s policy decisions. That is the part I would not do: it replaces
  a central role manager with per-process self-selection.
- The guard is fail-closed today: an unknown role changes nothing. A patch that
  computes the boolean from a mask must keep an explicit fallback for roles `> 7`,
  or `8+` silently becomes "allow".

### Working verdict

- **Legitimate as a semantic hybrid patch**, because the change is "interpret the
  role number the way the paired userland interprets it", and the underlying two
  states (allow/deny) already exist on `22H390`. It is the same class of change as
  the existing `IOGPU` / `IOSurface` ABI bridges.
- **Only with the entitlement gate preserved** (or a decision, recorded explicitly,
  that role management is delegated to the credential check). Widening the range
  alone is a guard removal.
- **It must fail closed**: keep `EINVAL` for roles outside the table, keep the
  credential check before the role test, and keep uniqueness in the resolver (one
  match for the `cmp w24, #0x2` / `cmp w24, #0x1` pair, one for the table entry).
- **Do not patch `runningboardd` or `IOGPU` for this.** Both are stock `24B156` and
  their requests are internally consistent.
- **Do not patch until C1 is isolated.** If the abort persists with a correct role
  (e.g. a manual `setpriority` with role `1`), the patch fixes nothing. That is the
  test below.

An alternative that keeps the kernel guard intact: make the role request use the
values `22H390` already accepts (`1` for foreground, `2` for background) in the
component that translates `RBSGPURole` to the Darwin role. That is a userland change
in a stock, signed `24B156` framework, so it is harder to deploy, but it weakens
nothing in the kernel. It should be evaluated as the preferred option before a
kernel policy patch.

---

## 8. Discriminating tests

1. **Isolate C1 from C2 (cheapest, no patch).** From a shell, set a foreground
   process's role explicitly with the value `22H390` accepts
   (`setpriority(5, pid, 1)` equivalent on device) while scrolling Photos, and
   count aborts. If aborts stop, C1 is the cause and the patch is worth it. If they
   continue, the role is not the gate and C2 stays primary.
2. **Which path returns the error.** Instrument nothing; compare the log message
   text. `runningboardd` logs `Error setting Darwin GPU to ...` from its own failure
   branch after `setGPURole:forPid:`; a successful `IOGPU` call with a failing XNU
   call shows the same message. Distinguish by checking whether
   `IOGPUDeviceSetAppGPURole` (selector `0x21`) returns an error for role `3` in a
   standalone probe. If it succeeds, the `EINVAL` is purely XNU.
3. **C2 test.** For one process, count `Unable to find function` lines within the
   same second as each abort. If every abort is covered by a pipeline failure, C2 is
   upstream and a role fix will not clear the black output.
4. **After any patch.** Role requests for `3/6/7` return success; zero
   `...BackgroundExecutionNotPermitted` aborts while scrolling Photos and opening
   the wallpaper picker; grid thumbnails survive lock/unlock; `IOSurface` probes from
   Round 6 still report `nNil=0 nTiled=0 nNoCast=0`.

---

## 9. What could not be verified

- Which of the two role-setting paths (`setpriority` vs `IOGPUDeviceSetAppGPURole`)
  returns the logged error, and which one gates command-buffer submission.
- Whether the GPU role read by `IOGPUFamily`'s submission path is the same process
  field written by `setpriority`. Offset matching across kexts is unreliable (the
  same displacement appears in unrelated structures such as `AppleUSBAudio`
  objects), so I did not claim it.
- The C2 log correlation: no unified log store was readable in this environment.
- Any runtime behaviour: nothing was executed on the device except read-only file
  listing and pulls.
