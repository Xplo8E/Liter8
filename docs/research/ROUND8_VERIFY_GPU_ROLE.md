# Round 8 verification: `setpriority` GPU role widening (`4784284`)

Date: 2026-12-21
Scope: read-only review of commit `4784284` against the `22H390` kernelcache and
the `24B156` kernelcache (both held locally, neither committed), plus read-only
listing of the device filesystem. No code changes, no device writes.

Verdict: **PASS**. Every claim below is CONFIRMED from the binary, with one
documentation nit and two limits that remain unverified by nature.

## Evidence base

| Item | Value |
| --- | --- |
| `22H390` `setpriority` (syscall 96) | `0xfffffff008335550` |
| GPU `which == 5` case entry | `0xfffffff0083356c8` |
| Accept test | `0xfffffff008335744` |
| `24B156` GPU case | `0xfffffff00a717128`, role test `0xfffffff00a7175c8` |
| Resolver | `Sources/Liter8Core/Resolvers/Kernel/KernelHybridGPURoleResolver.swift` |

`liter8 resolve kernel hybrid-gpu-role <22H390 kernelcache> --json` emits two
records at file offsets `20125516` / `20125520` (VA `0xfffffff00833574c` /
`0xfffffff008335750`): `1f070071` -> `1f1f0071` and `c1260054` -> `c8260054`.

## 1. Instruction semantics

CONFIRMED.

- `0xfffffff00833574c: 1f 07 00 71  cmp w24, #0x1` -> `1f 1f 00 71  cmp w24, #0x7`.
  Both are `SUBS WZR, W24, #imm12`, so both set NZCV with C = (w24 >= imm),
  Z = equality.
- `0xfffffff008335750: c1 26 00 54  b.ne` (cond `1`) -> `c8 26 00 54  b.hi`
  (cond `8`). Same imm19 = `310`, so the target stays `0xfffffff008335c28`.
  `HI` is `C == 1 && Z == 0`, i.e. unsigned-higher on the same flags as `NE`.
- The two instructions are adjacent; nothing between them clobbers NZCV. The
  nearest preceding flag writer is `cbnz w0, 0xfffffff008335c2c` at
  `0xfffffff008335740`, which does not set flags, so the `cmp` at `0x...74c`
  is what the branch reads.
- Role `2` is still caught by the earlier `b.eq` at `0xfffffff008335748`
  (target `0xfffffff008335c00`, `mov w1, #1`). Negative roles are
  unsigned-large and still take the EINVAL path, matching `24B156`.

## 2. Control flow / PAC

CONFIRMED.

- EINVAL target `0xfffffff008335c28` (`mov w23, #0x16`) and deny target
  `0xfffffff008335c00` (`mov w1, #1`) are unchanged by the patch.
- `0xfffffff00833574c` and `0xfffffff008335750` are not branch targets: a scan
  of every `B`/`BL`/`B.cond`/`CBZ`/`CBNZ`/`TBZ`/`TBNZ` in `__TEXT_EXEC.__text`
  finds no branch to either address. No `adrp`+`add` pair in the kernel
  materializes a pointer into `0xfffffff008335744..0xfffffff00833575c`, and no
  8-byte pointer to either address exists in the image.
- Neither word is a `BTI` landing pad or a `PACI*` instruction. The function is
  `pacibsp` at entry (`0xfffffff008335550`), but the patch does not touch the
  prologue, the epilogue at `0xfffffff008335c74`, or any signed return, so the
  PAC assumptions are unchanged.
- The patch only narrows which roles reach the EINVAL block (`w23 = 0x16`) or
  the shared tail; it does not add or remove any frame setup.

## 3. Blast radius

CONFIRMED for the code path; the caller identity is partially verified.

- The role test is inside the `setpriority` handler, which first does
  `proc_find` on the pid from the user argument block and a credential
  comparison (`bl 0xfffffff0085fc9c0` at `0xfffffff008335738`, returning a
  status consumed by `cbnz w0, 0xfffffff008335c2c`). Only after that does the
  GPU case run, so a caller still needs the ability to target the pid.
- `22H390` consults no GPU-role entitlement at this site: the only entitlement
  calls in the handler are `com.apple.private.set-carplay-mode`
  (`0xfffffff008335618`) and `com.apple.private.set-game-mode`
  (`0xfffffff008335970`), both on other `which` values.
- On the device, `runningboardd` holds `com.apple.private.set-gpu-role`,
  `com.apple.private.kernel.setpriority-darwin-role`, `com.apple.agx.gpurole`
  and `com.apple.private.jetsam.modify-priority` (read with `ldid -e` on
  `/rootfs/usr/libexec/runningboardd`). Those entitlements do nothing in the
  `22H390` path, so any caller that passes the pid/credential check gains the
  same states roles `1`/`2` already give it.
- Not verified: whether the pid check is unrestricted for a same-uid or
  privileged caller. The exact check does not change the conclusion that no
  new GPU permission is granted (see 4).

## 4. Does it grant new GPU capability?

CONFIRMED: no.

- The only write on the allow/deny path is `bfi w9, w8, #4, #1` on
  `[x0, #0x3f0]` inside `0xfffffff007ee2618` (`0xfffffff007ee2650`), i.e. one
  Darwin-background bit. `w1` is the boolean; `0xfffffff008335c04` selects a
  null or real target with `csel` and calls the same helper for every accepted
  role, so the newly accepted roles write the same single bit as role `1`.
- The `22H390` role table at `0xfffffff007010f54` reads `[0,1,7,6,2,5,8,1,4,0]`
  (verified in the binary). Roles `4..7` map to the same class as role `1`
  (`0`), role `3` maps to `2`, the class of the accepted role `2`. The
  `24B156` table at `0xfffffff007010764` reads `[0,1,7,6,2,5,8,9,1,4]`. So no
  newly accepted role reaches a GPU permission outside what `{1, 2}` reach.
- The priority value fed to `0xfffffff007ee47fc` (policy `0x2a`) differs per
  role, which is a scheduling hint, not an access permission.

## 5. Is the widening too broad?

CONFIRMED that it is not more permissive than `24B156`, but the `22H390`
boolean is coarser.

- The role table is consumed at `0xfffffff008335a7c` (indexed load) and the
  background mask `0x16` is applied at `0xfffffff008335aac` (`mov w9, #0x16`,
  `tst w8, w9`) only on the path that sets the priority, independent of the
  role test. The accept test's boolean is what sets the Darwin background bit.
- So roles `3`, `4` and `6` now take the allow path (`w1 = 0`, bit cleared)
  where `24B156` would store the role and let the priority path apply the
  background mask. That is a throttling-policy difference: `22H390` has one
  bit, `24B156` has a per-role byte. It does not add a GPU permission.
- Role `0` was rejected before and is now accepted on both path branches
  (table value `0` = allow class); `24B156` also accepts it. No role can
  escape a state that `24B156` keeps it in: `8+` is EINVAL in both kernels.

## 6. Resolver quality

CONFIRMED.

- No fixed offsets: the matcher scans every executable file range for the six
  words and validates the surrounding case (`b.eq` target `mov w1, #1`, branch
  target `mov wN, #EINVAL`, `mov w1, #0`, branch to `deny + 4`, `deny != EINVAL`,
  both targets inside the same executable range). Exactly one match is
  required; zero or several throw `noCandidate`.
- Exact pre-image: `PatchRecord.original` is recomputed from the matched
  register and the shipped `b.ne` condition, so a half-applied image (compare
  widened, branch still `b.ne`) has no match and fails closed. Applying to a
  byte-corrupted image fails with `preimageMismatch` in the applier.
- Idempotency: re-resolving the patched image returns byte-identical records
  (verified through the CLI on a patched copy), and `GuardedPatchApplier`
  reports `alreadyApplied`.
- Independent scan: a standalone script with the same structural rules finds
  exactly one match in the `22H390` kernelcache, both shipped and widened.
- Fooling attempt: no second candidate exists today. A lookalike would have to
  reproduce the whole case layout (deny `mov w1,#1` falling into the tail that
  the allow branch skips, EINVAL via `mov wN,#0x16`), and even then the
  resolver would fail closed on two matches rather than patch the wrong one.
- `24B156` fails closed (`noCandidate`), as intended: its case has no
  `cmp #2 / b.eq` accept test.

## 7. Test-state notes (not refutations)

- `Release22H390FixtureTests.test22H390BootHybridSEPComposesAndAppliesAllRecords`
  is skipped here (no private fixture root), so its `2213` count is not
  re-verified by this review. Independently,
  `liter8 resolve kernel boot-hybrid-sep <22H390 kernelcache>` returns `2223`
  records with `2223` unique offsets, which matches the other test's count.
- Doc nit: the resolver comment says the allow tail `b` "lands right after"
  `mov w1,#1`. The actual `mov w1,#1` is `0xfffffff008335c00` and the tail is
  `0xfffffff008335c04`; the `b` at `0xfffffff008335758` jumps to
  `0xfffffff008335c04` (`0xfffffff008335c08` in the a2s symbolization, which
  is off by one instruction for this target). The code's check
  (`allowTail == denyTarget + 4`) is correct.
- Unverified by nature: runtime GPU behaviour and whether the abort clears on
  device. The entry check for `which == 5` (`cbz w20`) and the credential
  comparison are untouched.
