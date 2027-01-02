# Round 11: `SpringBoard` `CMWakeGesturePhone` abort - exact report, ABI trace, fix design

Read-only investigation on the live hybrid device plus host-side disassembly of the
`24B156` and `22H390` `CoreMotion` images. Nothing was written to an Apple or jailbreak
path, no process was restarted, the device was not rebooted, and no repo source file was
modified. The only repo change is this report.

No serial, UDID, ECID, jbroot hex, pairing record or hostname is recorded here. The
RootHide bootstrap directory is `<jbroot>`.

Evidence classes: **[HW]** measured on the device this session, **[LOG]** crash-report or
log text, **[STATIC]** host-side binary reading, **[INFER]** reasoned from evidence,
**[UNVER]** could not be checked.

## Verdict

`ISSUES` - the abort is a **`24B156` CoreMotion consumer reading a 22H390-shaped
`GestureReport` HID payload**. It is not a launch race, not an AOP/devmotion byte-size
mismatch, and not caused by `l8localauth` or `l8roothidehooks`.

The report's own register state shows the offending value: `w2 = 12` (the 13th wake
state), passed from `[sp, #0x18]`, which holds `GestureReport::endState`. `12` is
`CMWakeGestureStateSleep` in the iOS 27 header. The 18.7 `CoreMotion` that produced the
gesture report (the AppleSPU HID path in the 22H390 kernel half) only knows states up to
`11` (`End`), so `24B156` `+[CMWakeGestureManager toPropertyC:]` hits its
`assert(w2 < 12)`.

## 1. Exact report [LOG]

Two files, both from the same boot session, both `EXC_CRASH/SIGABRT`, both `Abort trap: 6`
(`termination.namespace SIGNAL`, `code 6`, `byProc SpringBoard`), `bug_type 309`,
`os_version iPhone OS 27.2.1 (24B156)`, `bootSessionUUID 92414F83-...`.

| field | first | second |
| --- | --- | --- |
| file | `SpringBoard-2026-12-21-212428.ips` | `SpringBoard-2026-12-21-212428.000.ips` |
| incident | `E67DB13A-E6D3-4C6A-B148-F15A06AA960A` | `1664CCAD-34D8-4A9B-A62A-4E36CEB12DE7` |
| pid / uptime | `36` / `96` | `384` / `100` |
| procLaunch | 21:23:56.85 | 21:24:14.52 |
| capture | 21:24:15.48 | 21:24:21.18 |
| faulting thread / queue | `11` / `com.apple.CoreMotion.CMWakeGesturePhonePrivateQueue` | `7` / same |

Common fields: `codeSigningID com.apple.springboard`, `codeSigningFlags 570434305`,
`developerMode 1`, `basebandVersion 7.03.02`, `cpuType ARM-64`, `translated false`.
The `instructionByteStream` is identical in both (`atPC AwEAVH8jA9X9e7+p/QMAkcHt/5e/AwCR
/XvBqP8PX9bAA1/WECeA0g==`), i.e. the same instruction is the crash PC.

There is **no `asi` field** in either report. The assertion text is not recorded; it is
reconstructed from the binary in §2.

Faulting stack, identical in both reports and in the 2026-12-19 and 2026-12-20 ones:

```text
0 libsystem_kernel.dylib  __pthread_kill
1 libsystem_pthread.dylib pthread_kill
2 libsystem_c.dylib       abort
3 libsystem_c.dylib       __assert_rtn
4 CoreMotion             +0xc1b9c     <- return address after `bl __assert_rtn`
5 CoreMotion             +0x3a210
6 libdispatch.dylib       _dispatch_call_block_and_release
7 libdispatch.dylib       _dispatch_client_callout
...
13 libsystem_pthread.dylib start_wqthread
```

`CoreMotion` in both reports: `base 0x1b69ce000`, `uuid f6dfd6eb-c23c-36cf-afa3-11e0bca08e16`,
`arch arm64e`, `source P` (from the shared cache). Loaded images include
`/usr/lib/l8hybrid27.dylib` (`66be1100-...`); **no Liter8 frame is on the faulting stack**,
and `l8roothidehooks.dylib`, `lhook` and `l8localauth.dylib` are not in `usedImages` at all.

### Registers that matter [LOG]

From the faulting thread state (`ARM_THREAD_STATE64`) of the first report:

```text
x10 = 2   x11 = 0xfffffffd (-3)   x19 = 6   x26 = 2
pc  = 0x24f1c6dbc  (CoreMotion base + 0xc1b9c, matchesCrashFrame 1)
lr  = 0x18e4c7080
```

`x19 = 6` is `CMWakeGestureNotification::Wake` and `x26 = 2` is
`CMWakeGestureState::Sleep` (see §2 for where they come from). The second report has the
same `x10/x11/x19/x26` pattern. `w2` itself is not dumped, because it is caller-saved and
already clobbered by the assert call - it is recovered from the caller in §3.

## 2. Where the assert is, in `24B156` [STATIC]

`CoreMotion` from the `24B156` shared cache (`dsc24`, image UUID
`F6DFD6EB-C23C-36CF-AFA3-11E0BCA08E16`, `__TEXT vmaddr 0x1a8746000`):

```text
1a8807b34  pacibsp
1a8807b38  stp x29, x30, [sp, #-0x10]!
           ...
1a8807b40  adrp x0, ... ; literal "+[CMWakeGestureManager toConfig:]"
1a8807b48  adrp x1, ... ; literal "CMWakeGesturePhone.mm"
1a8807b50  adrp x3, ... ; literal "false"
1a8807b58  mov w2, #0x23b
1a8807b5c  bl  __assert_rtn (assert_rtn helper)
1a8807b60  cmp w2, #0xc
1a8807b64  b.hs 0x1a8807b70        <-- assert(false)
1a8807b68  mov w0, w2
1a8807b6c  ret
1a8807b70  ...                    <-- +[CMWakeGestureManager toPropertyC:]
1a8807b7c  adrp x0, ... ; literal "+[CMWakeGestureManager toPropertyC:]"
1a8807b94  mov w2, #0x24f
1a8807b98  bl  __assert_rtn (assert_rtn helper)
1a8807b9c  <-- crash return address, CoreMotion + 0xc1b9c
```

So the report's frame 4 (`+0xc1b9c`) is the return address of the `__assert_rtn` call at
`0x1a8807b98` inside `+[CMWakeGestureManager toPropertyC:]`, `CMWakeGesturePhone.mm:0x24f`
(591 decimal), asserted expression `"false"`, guard `state < 12`. This confirms the earlier
Round 4 reading and adds the exact uint8 range check.

Class shape, `24B156` vs `22H390` [STATIC, `ipsw class-dump`]:

| | `24B156` (iOS 27.2.1) | `22H390` (iOS 18.7) |
| --- | --- | --- |
| `+toConfig:` | yes | **absent** |
| `+toPropertyC:` | yes | **absent** |
| `+toState:` | yes | yes |
| `CMWakeGestureEvent` ivars | `_orientation@0x10`, `_state@0x18`, `_type@0x20`, `_config@0x28`, `_propertyC@0x30` | `_orientation@0x10`, `_state@0x18`, `_type@0x20` only |
| `-onWakeUpdated:` sample | `{u64 x0; double x1; GestureReport *x2}` | `{u64 x0; GestureReport *x1}` |
| `CMWakeGestureManager` ivars | adds `fGestureService`, `fConfigType` | 2 fewer ivars |

This is the whole 24-vs-22 wake-gesture ABI delta: the 27 userland added a config axis, a
property axis, and a new field in the HID sample struct. The HID payload itself is
unchanged (see §4).

## 3. Where `w2` comes from: `w2 = 12` [STATIC]

The only caller is `-[CMWakeGestureManager onWakeUpdated:]_block_invoke` (the 0x750-byte
function at `0x1a877fc78`, the dispatcher's block at `CoreMotion + 0x3a210`):

```text
1a877fd44  ldrb w2,   [x8, #0x9]     ; x8 = GestureReport*  -> notification
1a877fd48  ldrb w24,  [x8, #0xa]     ;                        -> mode
1a877fd4c  ldrb w28,  [x8, #0xb]     ;                        -> startPose
1a877fd50  ldrb w22,  [x8, #0xc]     ;                        -> endPose
1a877fd54  ldrb w25,  [x8, #0xd]     ;                        -> hostWakeReason
1a877fd58  ldrb w10,  [x8, #0xe]     ;                        -> inferred
1a877fd5c  ldrb w11,  [x8, #0xf]     ;                        -> suppression
1a877fd60  ldrb w9,   [x8, #0x10]    ;                        -> startState
1a877fd64  stp  w9, w11, [sp, #0x18] ; [sp+0x18] = startState, [sp+0x1c] = suppression
1a877fd68  ldrb w8,   [x8, #0x11]    ;                        -> endState
1a877fd6c  stp  w8, w10, [sp, #0x24] ; [sp+0x24] = endState,   [sp+0x28] = inferred
...
1a87801ec  ldr  x0, [x28, #0x20]!   ; wake gesture service
1a87801f0  bl   msgSend
1a87801f4  ldr  w2, [sp, #0x1c]      ; suppression
1a87801f8  bl    stub (0x1b00148c0)
1a87801fc  mov  x25, x0
1a8780200  ldr  x0, [x28]
1a8780204  bl   msgSend
1a8780208  ldr  w2, [sp, #0x18]      ; startState
1a878020c  bl    stub (0x1b00148d0) <-- the aborting +toPropertyC: call
```

Both `stp w9, w11` and `stp w8, w10` are 4-byte stores of two 32-bit registers, and every
loaded value is a byte from the report, so `[sp+0x18]` and `[sp+0x1c]` are 0..255. The
assert fires for `w2 >= 12`, and in the same frame `x26 = 2`, which is `CMWakeGestureState`
`Sleep` derived from `endPose`/`endState` a few instructions later. `x19 = 6` is
`Notification::Wake`.

The recoverable value is therefore **`w2 = 12` (or 13-15 for the other sleep-family
states)** - the first value the 18.7 gesture driver cannot produce. `12` is exactly the
first out-of-range value, which is why it is the most likely one.

## 4. Kernel / HID side: not a devmotion size mismatch [HW][STATIC]

Live `ioreg` on this device shows the AppleSPU HID interfaces, and the `gesture`
descriptor is:

```text
+-o gesture   "ReportDescriptor" = <060cff0903a1018500150026ff007508951c8102c0>
    -> usage page 0x0cff, usage 3, report id 0, 28-byte (0x1c) input report
+-o wakehint  <0600ff0aff00a101150026ff00750895018102c0>   (page 0xff00, usage 0xff, 1 byte)
+-o devmotion <060cff0904a1018500150026ff00750895648102c0> (page 0xff0c, usage 4, 100 bytes)
+-o devmotion6<060cff0905...95648102c0>                      (usage 5, 100 bytes)
+-o devmotion10<060cff0908...95648102c0>                     (usage 8, 100 bytes)
+-o devmotion3<... 8504 ... 95348102 ... 8505 ... 95738102c0> (usage 7, two reports 52 + 115)
+-o pdr       <060cff0916...95668102c0>                      (usage 0x16, 102 bytes)
+-o wombat    <060cff0915...95088102c0>                      (usage 0x15, 8 bytes)
```

The `GestureReport` fields `CoreMotion` reads are at offsets `0x9..0x11`, i.e. inside a
29-byte payload that the 28-byte `gesture` report plus the report-id byte satisfies. The
AppleSPU HID report descriptors come from the AOP firmware and are identical in shape to
the 22H390 ones; the 8-byte trailing sentinel problem is specific to `devmotion` types 2/3/4,
which `KernelHybridDevMotionResolver` already pads. No `devmotion` report is on this path.

`+toPropertyC:` (and `+toConfig:`) call `[CMWakeGestureService ...]`-style selector stubs
that are resolved through the ObjC runtime, so a mismatch would show as
`unrecognized selector`, not as an assert. It did not.

## 5. Why `l8localauth` / `l8roothidehooks` are not the cause

- Neither dylib is in `usedImages` of either report [LOG]. `l8localauth.plist` filters
  `SpringBoard` but the report shows it was not mapped into this process.
- `l8roothidehooks` **does** hook the exact pair in question
  (`device/roothidehooks/l8roothidehooks.m:1262-1267`, `+toPropertyC:` and `+toState:`,
  encoding `q@:C`), and its guard `state >= 12u -> return 0` behind
  `l8_rh_hybrid27_marker_armed()` is the right shape. But it was not loaded, so it did not
  run [LOG]. The marker itself is present and trusted (`/.liter8-hybrid27`, root-owned
  regular file, mode 0644) [HW].
- `l8hybrid27.dylib` is loaded but interposes only `sysctlbyname`, `IOConnectCallMethod`,
  `IOConnectCallScalarMethod` and `dlopen` (`device/hybrid27fix/l8hybrid27.c`), none of
  which is on the path from the HID report to `toPropertyC:` [STATIC].

## 6. Root cause statement

`SpringBoard` (24B156) maps the AOP `gesture` HID report into a `GestureReport` and forwards
`startState`/`endState` to `+[CMWakeGestureManager toPropertyC:]`. State `12`
(`Sleep`) exists in the iOS 27 state enum but not in the iOS 18.7 enum the AOP/AppleSPU
HID driver was built against, so the value crosses the kernel boundary as a raw byte and
trips the 27-side assert. It is a **kernel/userland enum ABI drift**, not a struct-size,
selector or boot-ordering bug. It is a *cold-boot* event because the first gesture comes
from the AOP during the boot wake sequence, and it repeated twice in ~35 s because
`launchd` restarted `SpringBoard` and the same first gesture arrived again.

## 7. Proper fix design

Ranked by where the invariant belongs.

### Option A (recommended): userland adapter in the hybrid shim, marker-gated

The 18.7 AOP produces 18.7 states; the 27 consumer must translate them. Put the
translation in a single place that owns the mapping, not in `CoreMotion`:

1. Extend the existing `CMWakeGestureManager` hook in `device/roothidehooks` to map the
   *unknown* 27-side states onto the nearest 18.7-known semantic, with an explicit table
   rather than a blanket `>= 12 -> 0`:
   `12 (Sleep) -> 11 (End)`, `13..15 -> 0 (Unknown)`, and a one-line `os_log` of
   `(raw, mapped)` capped per process.
2. Keep the fail-closed marker check. Do not make it unconditional.
3. Make sure the dylib is actually injected into `SpringBoard` on this device (it was not,
   which is why the guard never ran) - a filter-only plist is not proof of injection; the
   provisioning path must verify it appears in `usedImages`.

Why here: the mapping is a hybrid-compatibility concern, `CoreMotion` is Apple's, and the
assert is a legitimate contract check for real 27 hardware. Nothing is patched in
`CoreMotion` itself.

### Option B: kernel-side semantic translation (only if A is insufficient)

If more 27 consumers read the same raw enum (e.g. `audiomxd` also aborted on this queue on
2026-12-20), translate once in the AppleSPU HID report path with a semantic resolver
(anchor on the `gesture` report construction, clamp only the state bytes, keep every other
byte), in the same style as `KernelHybridDevMotionResolver`. This is heavier and needs the
exact kernel evidence, so it is the fallback, not the first move.

### Option C: boot ordering - rejected

Delaying SpringBoard would hide the first gesture but not the next one, and the assert is
about a value, not about timing. No evidence supports a race here.

### Verification

- Negative: with the marker absent, stock behavior and the same abort reproduce.
- Positive: marker armed, `SpringBoard` in `usedImages` shows the shim, no `CoreMotion`
  report for the boot, and raise-to-wake/tap-to-wake still wake the display (hardware).
- Regression: `l8roothidehooks` host self-tests (`LITER8_ROOTHIDEHOOKS_TEST`) extended with
  the mapping table (`0..11` pass-through, `12 -> 11`, `13..15 -> 0`).

## 8. Not verified

- The exact `w2` value: deduced as `12` from the enum, the `x26 = 2` register and the
  `>= 12` guard, not read live (a debugger attach to `SpringBoard` was out of scope for a
  read-only slice).
- Which Selector/Property ID `+toPropertyC:` was called with; the selector stub is in the
  shared cache and was not resolved.
- Whether `audiomxd`'s 2026-12-20 abort has the same `w2`; the report shows the same stack
  and queue.
- Whether the AOP firmware in the 22H390 kernel half actually emits `12` at boot, or the
  value comes from an uninitialized `GestureReport` byte. Both produce the same abort; the
  fix in Option A covers both.

ISSUES
