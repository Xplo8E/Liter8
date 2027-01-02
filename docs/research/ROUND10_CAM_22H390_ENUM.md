# Round 10 follow-up: authentic `22H390` `D331p` → `CVAVideoPipelineDevice` enum

- **Date:** 2026-12-22
- **Repo:** Liter8, head `630ba94`
- **Agent:** research sub-agent (read-only)
- **Scope:** verify the authentic `D331p` (`iPhone11,6`) enum selected by `22H390`
  `CMCapture` `BWStreamingCVAFilterRenderer`, compare `AppleCVAPhoto` tables with
  `24B156`, check `cvadepth-iOS.metallib`, and outline the resolver patch design.
  No repo file was changed except this report; nothing was downloaded; the device
  was not touched.

## 0. Evidence classes

- **[BINARY]** read from a shipped binary/data table at a named address/hash.
- **[BINARY-22H390]** read from the `22H390` (iOS 18.7.12) shared cache extracted this session.
- **[LOCAL]** local filesystem action (decryption/mount/extraction under `firmware-research/` and `/private/tmp/`).
- **[DOC]** from `docs/research/ROUND10_CAMERACAPTURED_EXC.md`.
- **[INFER]** deduced; not executed on hardware.

---

## 1. Headline answer

**`22H390` `CMCapture` selects `CVAVideoPipelineDevice` enum `0x6` (rear) / `0x7` (front) for `"D33"` (covering `D331` and `D331p`).**

- The `22H390` chain uses `-[NSString hasPrefix:]` with the literal **`"D33"`**
  (not `"D331"`): `0x1a6e12138 adrp x2` → `0x1a6e1213c add x2, x2, #0xd8`
  (CFString at `0x1f24340d8`, cstring `0x1a72835b4` = `"D33\0"`),
  `bl hasPrefix:`, then `cmp w21, #0x2; mov w8, #0x6; b 0x1a6e12174`.
  At `0x1a6e12174`: `cinc x2, x8, eq`, so `x2 = 6` for rear
  (`w21 != 2`) and `x2 = 7` for front (`w21 == 2`). **[BINARY-22H390]**
- `24B156` `AppleCVAPhoto`'s valid-device set **contains both `6` and `7`**
  (its 60-entry enum table at `0x2578aa110` yields the unique set `1..0x33`).
  `22H390` `AppleCVAPhoto`'s corresponding table (`0x1bb5558f0`) contains
  `6` and `7` too (`0..0x32` unique set). No `AppleCVAPhoto` change is needed. **[BINARY]**
- `24B156` `AppleCVAPhoto` also differs only in endpoints (adds `0x33`, drops
  `0x0`); both builds have `6` and `7` exactly once. **[BINARY]**

So the follow-up fix must map `hasPrefix:@"D33"` → rear `6`, front `7` in
`BWStreamingCVAFilterRenderer prepareForRenderingWithParameters:...`, matching
the authentic `22H390` behavior. The Round 10 §5.1 estimate of "rear 0x12/0x13"
was the `N104` branch's values; the authentic `D33` values are **6/7**.

---

## 2. What was previously missing and is now accessible (`[LOCAL]`)

Round 10 could not inspect `22H390` `CMCapture` because the System cryptex
`094-33029-046.dmg.aea` (`Cryptex1,SystemOS` in `BuildManifest.plist`) was
AEA-encrypted and no `22H390` shared cache had been extracted.

Actions this session (outside the repo):

1. `/Users/tretrauit/Documents/code/firmware-research/22H390/work/iPhone11,2,iPhone11,4,iPhone11,6_18.7.12_22H390_Restore/094-33029-046.dmg.aea`
   (1.6 GB) → decrypted with `aea decrypt` using the key from local
   `ipsw fw aea --key` (no network) → `os-dec/094-33029-046.dmg`
   (4,282,384,384 bytes, SHA-256 `1e6eaa714116c2abec9f7a790ef7f0a258cacd31e5ddb97f6c63651b0ded517b`).
2. Mounted read-only at `/private/tmp/l9/sys22`; it contains
   `System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e*`
   (69 files, 3.8 GB; OS 18.7, 3861 images, cache UUID
   `EF0E3993-EA01-3DB0-82D5-F671453A1235`).
3. Extracted read-only to `/private/tmp/r10-22/`:
   - `CMCapture` (LC_UUID `3B80233C-EF8D-3AE0-BABC-5C3556649207`, iOS 18.7)
   - `AppleCVAPhoto` (LC_UUID `8E3CFD50-FEA1-3AC5-A544-5353BFBA381A`, iOS 18.7)
4. Extracted `24B156` `CMCapture` to `/private/tmp/r10-24/` for side-by-side
   comparison: LC_UUID `BFCCB26A-7CC0-3ADE-B061-279FF0F073B9` (matches Round 10),
   cache UUID `07EF4A9A-C939-3BEC-A8A7-0B100FE5813F`.

The earlier `22H390` OS-resource mount at `/private/tmp/l9/os22` and the
`24B156` mount at `/private/tmp/l9/os24` were still present and used for the
resource comparison.

---

## 3. `22H390` `CMCapture` chain — exact evidence (`[BINARY-22H390]`)

Method:
`-[BWStreamingCVAFilterRenderer prepareForRenderingWithParameters:inputVideoFormat:inputMediaPropertiesByAttachedMediaKey:]`
at `0x1a6e11ffc`..`0x1a6e12b70` (`22H390` `CMCapture`, image base `0x1a6bcb000`).
`FigCaptureGetModelSpecificName` at `0x1a6bd7eec`; its result is in `x23` and
the camera position (`-[AVCaptureDevice position]` result) is in `w21`.

### 3.1 First four prefix branches (`0x1a6e120fc` .. `0x1a6e12170`)

| CFString object | cstring VA → text | Branch site | `w8` | `cinc x2, x8, eq` result |
| --- | --- | --- | --- | --- |
| `0x1f2434098` | `0x1a72835aa` = `"N841"` | `0x1a6e120fc` | `#0x8` | rear `0x8` / front `0x9` |
| `0x1f24340b8` | `0x1a72835af` = `"D321"` | `0x1a6e12118` | `#0x4` | rear `0x4` / front `0x5` |
| `0x1f24340d8` | `0x1a72835b4` = `"D33"` | `0x1a6e12138` | `#0x6` | **rear `0x6` / front `0x7`** |
| `0x1f2426c78` | `0x1a726708e` = `"N104"` | `0x1a6e12158` | `#0x12` | rear `0x12` / front `0x13` |

Exact `D33` block:

```text
1a6e12138: adrp x2, 0x1f2434000
1a6e1213c: add  x2, x2, #0xd8        ; CFString "D33"
1a6e12140: mov  x0, x23
1a6e12144: bl   _objc_msgSend$hasPrefix:
1a6e12148: cbz  w0, 0x1a6e12158      ; miss -> N104 test
1a6e1214c: cmp  w21, #0x2            ; 2 = AVCaptureDevicePositionFront
1a6e12150: mov  w8, #0x6
1a6e12154: b    0x1a6e12174
...
1a6e12174: cinc x2, x8, eq           ; front -> 7, rear -> 6
1a6e12178: bl   _objc_msgSend$videoPipelinePropertiesForDevice:
```

The `isFrontCamera` argument at the throw site is `cset w8, eq` on
`cmp w21, #0x2` (`0x1a6e12b1c..0x1a6e12b20`), confirming `w21 == 2` is front.
The full chain has 54 `hasPrefix`/format references; the string table is the
contiguous block starting `0x1a72835aa`:
`N841\0D321\0D33\0D42\0D43\0J317\0J318\0J320\0J321\0D79\0J417\0...\0J818\0`
plus the throw format string at `0x1a728365f`.

### 3.2 `24B156` counterpart

`24B156` `CMCapture` method at `0x1b0e002b4` (`__TEXT` base `0x1b0a63000`).
Its chain starts directly at `N104`:

```text
1b0e00430: bl  _FigCaptureGetModelSpecificName
1b0e00434: mov x23, x0
1b0e00438: adrp x2, 0x1e559f000
1b0e0043c: add  x2, x2, #0x148      ; CFString "N104"
1b0e00440: bl   _objc_msgSend$hasPrefix:
1b0e00444: cbz  w0, 0x1b0e00458     ; miss -> "D42"
1b0e00448: cmp  w21, #0x2
1b0e0044c: mov  w8, #0x12
1b0e00450: cinc x2, x8, eq
1b0e00454: b    0x1b0e004b0
```

The 60 compare strings decoded from `24B156` exactly match Round 10 §3.2
(`N104 D42 D43 D79 J417 … J818`, no `D321`/`D33`/`D331`/`D331p`, no `N841`).
The shared tail at `0x1b0e004b0` is
`adrp x25; ldr x0, [x25,#0xe8]; bl videoPipelinePropertiesForDevice:`.
No branch in the `24B156` chain assigns enum `6` or `7`
(only `22H390` has `mov w8, #0x6`). **[BINARY]**

Note: `22H390` also had `D321` (4/5), `N841` (8/9) and `J317/J318/J320/J321`
branches that `24B156` dropped. They are outside this task's `D331p` scope.

---

## 4. `AppleCVAPhoto` enum tables (`[BINARY]`)

Round 10's `initForVideoPipelineDevice:` at `0x25786f7e4` iterates a 60-qword
key table and builds a set/tree of valid `CVAVideoPipelineDevice` enums; the
passed device (`x2`, stored at `[sp,#0x278]`) is looked up in that tree at
`0x2578745e0`; a miss returns `nil` (`0x25787460c`).

- `24B156` `AppleCVAPhoto` (`__TEXT` base `0x257859000`): table base pointer
  `0x2578aa110` (`x22` runs `0x8..0x1e0`, i.e. 60 qwords at `0x2578aa118..0x2578aa2f0`).
  Unique values: **`1..0x33`** (51 values; includes `4,5,6,7,8,9`).
  qword at `0x2578aa110` itself is `0` and is skipped by the loop.
- `22H390` `AppleCVAPhoto` (`__TEXT` base `0x1bb504000`): counterpart function
  starts at `0x1bb51b4c4`; table base `0x1bb5558f0` (`x20` runs `0..0x1d8`, 60 qwords).
  Unique values: **`0..0x32`** (includes `6,7`).
- Diff: `24B156` adds `0x33`, drops `0x0`; `6` and `7` exist in both, once each.
  `AppleCVAPhoto` contains no board/model-name strings. **[BINARY]**

Therefore a `CMCapture` patch mapping `"D33"` to `6`/`7` is accepted by the
`24B156` `AppleCVAPhoto` lookup as-is.

---

## 5. `cvadepth-iOS.metallib` and resources (`[LOCAL]`, `[BINARY]`)

| Resource | `22H390` (`/private/tmp/l9/os22`) | `24B156` (`/private/tmp/l9/os24`) |
| --- | --- | --- |
| `AppleCVAPhoto/Resources/cvadepth-iOS.metallib` | present, 453,228 B, SHA-256 `8aa9aea75899dadadf712a94f0c33779c022ad3b2d9caffadca54370992bd233` | **absent** |
| `AppleCVAPhoto/Resources/g11p/` | present (`functions`, `pipelines.desc`, `pipelines.g11p`) | **absent in base cryptex** (live hybrid supplies it from the donor overlay per Round 10) |
| `AppleCVAPhoto/Resources/` entry count | 120 | 110 |

This confirms Round 10 §6.1: `cvadepth-iOS.metallib` (and `g11p`) are
`22H390` donor resources, not in the `24B156` System cryptex. **[LOCAL][BINARY]**

---

## 6. Resolver patch design outline (follow-up implementation)

Existing resolver: `Sources/Liter8Core/Resolvers/Userland/DyldSharedCacheA12CameraCapsResolver.swift`.
It owns the `.25.dylddata` capability-table relocation (`dsc-a12-camera-caps-data`)
and the `.11`/`.13` code retargets (`dsc-a12-camera-caps-avf` / `-cm`), including
`dyld_cache_slide_info5` chaining, `CS_CodeDirectory` SHA-256 page-slot updates,
exact-UUID/original-word guards, and already-applied idempotency.

Suggested new plan in the same resolver, e.g. `dsc-a12-camera-cva-cm` (target `.cm`,
code image = `.13` `CMCapture`; data image = `.25.dylddata`).

### 6.1 Semantic anchor (no fixed offsets)

1. Find the unique `BWStreamingCVAFilterRenderer prepareForRendering...` chain in
   `CMCapture` `.13` by structure: a `bl` whose target is the
   `FigCaptureGetModelSpecificName` function (that function's body contains the
   `MobileGestalt_copy_hwModelDescriptionForCamera` call chain and the
   "AP"/"DEV" suffix trimming — can be recognized semantically; alternatively
   anchor on the unique run of `adrp x2; add x2; bl hasPrefix:` blocks followed
   by the `"Failed to find CVAVideoPipelineDevice for modelSpecificName: %@..."`
   CFString + `objc_exception_throw`). Require exactly one match.
2. Decode each `adrp/add x2` pair in the chain to its CFString and read the
   cstring via the slide-info5 pointer chain (`valueAdd + runtimeOffset`).
   Require the compare set to contain `N104`, `D42`, `D43`, and to NOT already
   contain `D33`/`D321`/`N104`-style A12 entries (fail closed on unexpected sets).
3. Locate the shared tail after the first `cinc x2, x8, eq`
   (`0x1b0e00450` → `b 0x1b0e004b0`, the three-instruction
   `adrp x25; ldr x0; bl videoPipelinePropertiesForDevice:` block in `24B156`).
   Verify exactly one branch instruction (`b`) references it from the N104 block.

### 6.2 Code cave in `24B156` `.13` `CMCapture` `__TEXT` tail

`24B156` `CMCapture` `__TEXT` segment is `VA 0x1b0a63000..0x1b13ab000`
(`__TEXT.__unwind_info` ends at `0x1b13a7958`). In the real `.13` subcache
(header mapping `VA 0x1b0400000 → file 0`), `0x1b13a7958` maps to file offset
`0xfa7958`; bytes `0xfa7958..0xfa8000` are **all zero** (0x6a8 bytes; the next
embedded Mach-O starts at `0xfa8000` = `VA 0x1b13a8000`, so do not cross the
page boundary). **[LOCAL][BINARY]**

- All branches from `0x1b0e00438` to this cave fit:
  - `b cave` (replace `adrp x2` at `0x1b0e00438` with `b`) — displacement
    `0x5a7520` bytes (< 128 MiB).
  - `bl hasPrefix:` from cave to `0x1b8003e30` — `+0x6c5c4d8` ≈ 113.6 MiB
    (< 128 MiB, fits).
  - `b 0x1b0e004b0` back to tail — `-0x5a74a8` bytes (fits).
- Only the N104 block (`0x1b0e00438..0x1b0e00454`) is replaced; other handlers
  that branch to `0x1b0e00450` (`cinc`) are unaffected (`0x1b0e008b0`,
  `0x1b0e00944`, `0x1b0e00a74`).
- Cave block (18 instructions, 72 bytes; fits in the 0x6a8-byte pad):

```text
cave:                            ; entered from b at 0x1b0e00438; x0=name, x23=name, x21=position
  adrp x2, <new "D33" CFString>
  add  x2, x2, #off
  bl   hasPrefix:                ; x0 is still the model name (matches original N104 block)
  cbnz w0, hit_d33
  adrp x2, <N104 CFString>       ; recreate original N104 test (0x1b0e00438..0x1b0e00444)
  add  x2, x2, #off
  mov  x0, x23
  bl   hasPrefix:
  cbnz w0, hit_n104
  b    0x1b0e00458               ; miss both -> original D42 chain
hit_d33:
  cmp  w21, #0x2
  mov  w8, #0x6
  cinc x2, x8, eq                ; rear 6 / front 7
  b    0x1b0e004b0               ; shared videoPipelinePropertiesForDevice: tail
hit_n104:
  cmp  w21, #0x2
  mov  w8, #0x12
  cinc x2, x8, eq                ; rear 0x12 / front 0x13
  b    0x1b0e004b0
```

- Guard: verify the cave region original bytes are all zero (or all `nop` if
  choosing an equivalent) over `caveLen = 72`; verify `0x1b0e00438..0x1b0e00454`
  original instruction words exactly match the `24B156` pre-image; verify
  CMCapture UUID `BFCCB26A-7CC0-3ADE-B061-279FF0F073B9` and cache UUID
  `07EF4A9A-C939-3BEC-A8A7-0B100FE5813F`.
- Page hash: `.13` page `0xfa4000` (page index `0x3e9`) needs one
  `CS_CodeDirectory` SHA-256 slot update — the existing `buildCodeSignatureRecords`
  already supports arbitrary code pages.

### 6.3 New `"D33"` `NSString` constant (required)

`24B156` `CMCapture` has no `"D33"` prefix constant (its cstring block has only
`N104`, `D42`, ...; `strings` contains no `D33` string except an unrelated
base64 blob). A new constant string object is therefore needed:

- `__NSConstantString` object (32 B) + `"D33\0"` cstring (4 B), with
  `isa = ___CFConstantStringClassReference` (24B156 `0x1edda4fc0`, an
  authenticated chained pointer in CoreFoundation `__DATA_DIRTY.__objc_data`),
  `flags = 0x7c8`, `cStringPtr = <new "D33">`, `length = 3`.
- Place it in a `.25.dylddata` zero tail with the existing `slide_info5`
  cave/page-start chaining (e.g., extend the existing data cave layout from
  `0x730` bytes to include the 48-byte constant, or add a new guarded data-plan
  cave in a page with a zero tail ≥ `0x48`; 233 candidate pages ≥ 0x40 exist in
  the two RW slide_info5 mappings). Reuse the existing `encodeSlidePointer5`
  strategy, but note the `isa` pointer is an authenticated chain pointer
  (`0x802d...` form): preserve its auth/high bits and only rewrite the `next`
  chain delta. Alternatively place the `"D33"` cstring inside the `.13` code
  cave (readable, r-x) and the object in `.25.dylddata`; the cstring pointer
  then needs a normal slide-pointer5 encoding to the code page.
- If extending the existing `dsc-a12-camera-caps-data` cave, update its
  `caveTotalSize`/layout constants and the already-applied detection together
  (it currently expects a fixed `0x730` byte cave immediately before
  `page_starts[tailPage]`). A separate `dsc-a12-camera-cva-cm-data` plan avoids
  touching the existing capability-table cave payload.

### 6.4 AppleCVAPhoto

No change. The `24B156` valid-enum set already includes `6` and `7`; `22H390`
also includes them. Round 10's "validate chosen enum is ≤ 0x33" holds; further
validate `6`/`7` are in the `24B156` table during the patch design if desired.

---

## 7. What remains unverified

- No device or simulator execution: the patch design and enum mapping are static
  analysis only; camera-session behavior on the hybrid device is **unverified**.
- The `24B156` cave site (`VA 0x1b13a7958`) was verified zero in the `.13`
  subcache file and outside any section; follow-up code must still assert the
  zero pre-image and non-overlap with any image stub section at patch time.
- The exact `__NSConstantString` `isa` encoding (`0x802dab846dda4fc0`) was
  observed, not yet reproduced in a new object; the follow-up must verify
  dyld's slide_info5 rebase/signing accepts a synthesized authenticated pointer
  in the data cave (or copy the existing object bytes untouched and only
  redirect its `cStringPtr`/`length` where applicable).
- The live device's `cmcapture` uses the donor `g11p` overlay and may still be
  missing `cvadepth-iOS.metallib` (Round 10 §6.1); unrelated to this enum fix.

---

## 8. Summary

| Question | Answer |
| --- | --- |
| `22H390` `CMCapture` inspectable locally? | **Yes** — decrypted `094-33029-046.dmg.aea` (key from local `ipsw`), mounted at `/private/tmp/l9/sys22`, `CMCapture` extracted. |
| Authentic `D331p` branch string | `hasPrefix:@"D33"` (covers `D331`/`D331p`) |
| Authentic enum for `D331p` | **rear `0x6` / front `0x7`** (`cinc x2, x8, eq` on `w21 == 2`) |
| `24B156` `AppleCVAPhoto` accepts `6`/`7`? | **Yes** — valid enum set `1..0x33` includes both |
| `cvadepth-iOS.metallib` | Present in `22H390`, absent in `24B156` base cryptex |
| `24B156` `CMCapture` cave space | **Yes** — 0x6a8 zero bytes at end of `__TEXT` page `0x1b13a4000` (`VA 0x1b13a7958`, file `0xfa7958` in `.13`); 72-byte block fits, all branches in range |
| Reuse existing `hasPrefix:` slot? | Not needed; a dedicated cave is cleaner and avoids changing any other board's branch |
| Blocker | None for implementation; only new `"D33"` `NSString` constant object + slide-info5 cave work remains for the follow-up |

**Status: PASS** (authentic `22H390` enum verified from binary; follow-up resolver design is ready with exact addresses, guards, and cave space; hardware behavior remains unverified).
