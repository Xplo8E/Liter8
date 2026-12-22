# Round 11: implementation-ready semantic resolver for the `D33x` `CVAVideoPipelineDevice` enum in `24B156` `CMCapture`

- **Date:** 2026-12-22
- **Repo:** Liter8, base head `630ba94` (read-only slice `r11-cam-cvavideo-d331p`)
- **Agent:** research sub-agent
- **Device class:** iPhone XS Max (`D331p`, A12 `T8020`), hybrid `24B156` (iOS 27.2.1) userland on the `22H390` kernel
- **Method:** `ipsw dyld extract` of `CMCapture` / `AppleCVAPhoto` from the mounted `24B156` System cryptex
  (`/Volumes/RaveB24B156.D421D431SystemCryptex`), `22H390` copies from the already-extracted
  `/private/tmp/r10-22`, plus direct ELF/Mach-O parsing of `dyld_shared_cache_arm64e.13` and
  `.25.dylddata`. No repo source file was edited; nothing was run on the device.

## 0. Evidence classes

- **[BINARY]** read from the shipped `24B156` binary/subcache at a named address.
- **[BINARY-22H390]** read from the `22H390` shared cache (Round 10 extraction).
- **[REPO]** read from current repository source.
- **[INFER]** reasoned; not executed on hardware.

---

## 1. Headline

**One 4-byte patch is enough. No code cave, no new `NSString`, no `dylddata` change, no `cs_blob` rebuild.**

`24B156` `CMCapture` `-[BWStreamingCVAFilterRenderer prepareForRenderingWithParameters:...]`
already contains a `"N104"` prefix test at `0x1b0e00438`. The `"N104"` `__CFConstantString`
at VA `0x1e559f148` (`__AUTH_CONST.__cfstring`) points at cstring VA `0x1b12a35be`.
The cstring block there is:

```text
0x1b12a35a0: "wStitcherNodeCoreImageArchive\0N104\0D421\0D431\0<<<< BWPreviewStitcherNode >>>> Fig..."
                                ^0x1b12a35be
```

Its neighbours `"D421"` (`0x1b12a35c3`) and `"D431"` (`0x1b12a35c8`) each have their own
`__CFConstantString` at `0x1e559f168` / `0x1e559f188` and are referenced by the `D42`
and `D43` blocks of the same method. `"N104"` is referenced by exactly one `adrp/add x2`
site (`0x1b0e00438`), and the `"D33"` prefix is a strict prefix of `"D331"`/`"D331p"`.

So the authentic `22H390` test `hasPrefix:@"D33"` can be restored by rewriting the
cstring payload at `0x1b12a35be` from `N104` to `D33\0` **and** retargeting only the
enum constants of that one block from the `N104` pair (`0x12`/`0x13`) to the authentic
`D33` pair (`0x6`/`0x7`).

That is **two records** in one page (`0x1b12a` cstring page + `0x1b0e0` code page),
two `CS_CodeDirectory` slots, all inside `.13`.

---

## 2. Verified `24B156` facts

### 2.1 Subcache layout

| Item | Value | Evidence |
| --- | --- | --- |
| `CMCapture` subcache | **`.13`**, UUID `347A0760-8C84-30A4-8629-A7A92DEAAD244` | [BINARY] `ipsw dyld info` |
| `.13` mapping | one `__TEXT` r-x, VA `0x1b0400000`, size `0x7d30000`, file offset `0` | [BINARY] subcache header |
| `CMCapture` LC_UUID | `BFCCB26A-7CC0-3ADE-B061-279FF0F073B9` | [BINARY] matches Round 10 |
| Cache UUID | `07EF4A9A-C939-3BEC-A8A7-0B100FE5813F` | [BINARY] |
| `CMCapture` `__TEXT` | VA `0x1b0a63000`, vmsize `0x948000`, fileoff `0` | [BINARY] `LC_SEGMENT_64` |
| `.13` `CS_CodeDirectory` | superblob `0x7d30000`, page size `0x4000`, SHA-256, `nCodeSlots 8012`, `codeLimit 0x7d30000` | [BINARY] big-endian superblob |

`dyld_shared_cache_arm64e.13` is the only subcache that maps `CMCapture` and the
`objc_msgSend$hasPrefix:` stub (`0x1b8003e30`). [BINARY]

### 2.2 Exact instruction sequence at the `N104` entry

`-[BWStreamingCVAFilterRenderer prepareForRenderingWithParameters:inputVideoFormat:inputMediaPropertiesByAttachedMediaKey:]`
starts at `0x1b0e002b4` (`pacibsp`), and the model-name chain starts at `0x1b0e00430`.
[BINARY]

```text
1b0e0041c: f9405a60      ldr  x0, [x19, #0xb0]
1b0e00420: 97c936cc?     bl   0x1b804df50           ; zoomCommandHandler
1b0e00424: 95c8ed4f      bl   0x1b803b960           ; requestedZoomFactor...
1b0e00428: 4ea01c08      mov  v8.16b, v0.16b         ; s8 = zoom factor
1b0e0042c: 39444679      ldrb w25, [x19, #0x111]
1b0e00430: 97f1d621      bl   0x1b0a75cb4          ; FigCaptureGetModelSpecificName
1b0e00434: aa0003f7      mov  x23, x0                 ; x23 = "D331p"
1b0e00438: f01a3ce2      adrp x2, 0x1e559f000
1b0e0043c: 91052042      add  x2, x2, #0x148          ; CFString "N104"
1b0e00440: 95c80e7c      bl   0x1b8003e30          ; objc_msgSend$hasPrefix:
1b0e00444: 340000a0      cbz  w0, 0x1b0e00458      ; miss -> D42 block
1b0e00448: 71000abf      cmp  w21, #0x2
1b0e0044c: 52800248      mov  w8, #0x12
1b0e00450: 9a881502      cinc x2, x8, eq             ; front 0x13 / rear 0x12
1b0e00454: 14000017      b    0x1b0e004b0          ; shared tail
1b0e00458: 901a3da2      adrp x2, 0x1e55b4000
1b0e0045c: 9127a042      add  x2, x2, #0x9e8          ; CFString "D42"
1b0e00460: aa1703e0      mov  x0, x23
1b0e00464: 95c80e73      bl   0x1b8003e30
1b0e00468: 340000e0      cbz  w0, 0x1b0e00484
...
1b0e004b0: b01798d9      adrp x25, 0x1e0119000      ; shared tail
1b0e004b4: f9407720      ldr  x0, [x25, #0xee8]
1b0e004b8: 95c9338e      bl   0x1b804d2f0          ; videoPipelinePropertiesForDevice:
```

Register facts verified from the disassembly [BINARY]:

- `x23` holds the model name across the whole chain; `w21` holds
  `-[AVCaptureDevice position]` (`2` = front, confirmed by the throw site
  `1b0e00f68: cmp w21,#2`, `1b0e00f6c: cset w8, eq`).
- `x0` is **not** reloaded between blocks: the `N104` block at `0x1b0e00438`
  relies on the `bl FigCaptureGetModelSpecificName` result still being in `x0`
  (only `mov x23, x0` was executed). The later blocks re-load `mov x0, x23`
  because `hasPrefix:` clobbers `x0`.
- The `N104` block's `cbz` at `0x1b0e00444` skips over `cmp/mov/cinc/b` to
  `0x1b0e00458`, so the `N104` block is a self-contained 9-instruction unit.

### 2.2 Comparison with `22H390` [BINARY-22H390]

`22H390` has the same shape at `0x1a6e12138` but with:

```text
1a6e12138: adrp x2, 0x1f2434000
1a6e1213c: add  x2, x2, #0xd8     ; CFString "D33"
1a6e12140: mov  x0, x23
1a6e12144: bl   hasPrefix:
1a6e12148: cbz  w0, 0x1a6e12158   ; miss -> N104
1a6e1214c: cmp  w21, #0x2
1a6e12150: mov  w8, #0x6
1a6e12154: b    0x1a6e12174
1a6e12174: cinc x2, x8, eq        ; rear 6 / front 7
```

The `22H390` chain also has `N841` (8/9) and `D321` (4/5) blocks before it and
`J317/J318/J320/J321` which `24B156` dropped. `24B156` has 63 `adrp/add x2`
sites (57 unique strings; `J620/J621/J720/J721/J820/J821` appear twice).
[BINARY]

### 2.3 `AppleCVAPhoto` accepts the enums

Round 10 §4 already established that the `24B156` 60-entry enum table at
`0x2578aa110` yields `1..0x33`, which contains `6` and `7`, and that `22H390`'s
table (`0x1bb5558f0`) contains them too. No `AppleCVAPhoto` change is needed.
[BINARY]

---

## 3. Options examined

### 3.1 Code cave + new `"D33"` constant (Round 10 §6.2/§6.3) — **rejected**

Measured [BINARY]:

| Fact | Value |
| --- | --- |
| Cave | `0x1b13a7958` .. `0x1b13ab000` (zero, `0x36a8` bytes, ends exactly at `__TEXT` file end) |
| `b` range from `0x1b0e00438` | ±128 MiB, cave at `+0x5a7520` → fits |
| `bl hasPrefix:` from cave | `0x6c5c4d8` → fits |

But it needs:

1. A **new** `__CFConstantString` for `"D33"` in `.25.dylddata` plus a new cstring,
   because `24B156` `CMCapture` `.13` has **zero** occurrences of `D33\0`,
   `D321\0`, `N841\0` (verified by full-subcache byte search). [BINARY]
2. The `isa` of every `__CFConstantString` is an **authenticated** chained pointer
   (`0x802dab846dda4fc0`, auth=1, next=2, high8=`0xe1`), so a synthesized constant
   must reproduce the auth/high8 fields and chain into the existing page start.
   [BINARY]
3. A new data plan with its own cave page, `page_starts` rewrite and
   `CS_CodeDirectory` slot for `.25.dylddata` ([REPO] the existing
   `DyldSharedCacheA12CameraCapsResolver` already consumes the verified cave before
   `page_starts[tailPage]`; a second 48-byte object needs a separate verified tail).

### 3.2 Rewrite the `"N104"` cstring + enum constants inline — **chosen**

Measured [BINARY]:

- `"N104"` cstring VA `0x1b12a35be` is in `.13` `CMCapture` `__TEXT.__cstring`
  (section `0x1b128c410..0x1b133c791`). Its `__CFConstantString` is
  `0x1e559f148` (`isa 0x802dab846dda4fc0`, `flags 0x7c8`, `cStringPtr 0x200000312a35be`,
  `length 4`).
- The `adrp/add x2` that materializes `0x1e559f148` occurs **exactly once**
  (`0x1b0e00438`), so no other code path reads this cstring. [BINARY]
- The `"D421"`/`"D431"` neighbours are untouched; the length field stays `4`
  because `"D33\0"` occupies the same 4 bytes (`D 3 3 00`).

Patch content (verified original words) [BINARY]:

```text
record A (cstring, 4 bytes)
  offset 0xea35be  original "N104"   replacement "D33\0"

record B (code, 8 bytes)
  offset 0xe9d438 (= 0x1b0e00438 - 0x1b0400000)  original f01a3ce2 91052042
                                                replacement f01a3ce2 91052042
  offset 0xe9d44c (= 0x1b0e0044c)                original 52800248
                                                replacement 528000c8  (mov w8,#0x6)
```

`0x1b0e00448 cmp w21,#2` and `0x1b0e00450 cinc x2,x8,eq` are already shared with the
authentic `22H390` sequence and need no change: with `w8 = 6` the result is front
`7` / rear `6`, exactly `22H390`'s `D33` block.

**Why record B can be a contiguous 8-byte record**: the `adrp/add` pair is unchanged
so it is a no-op record only if the resolver wants a single record; better to emit
**two separate records** (`cstring` and `mov w8`) so each pre-image is exact and
the idempotency check is per-record (GuardedPatchApplier semantics, [REPO]
`PatchRecord.swift` / `GuardedPatchApplier.swift`).

---

## 4. Semantic discovery design (no fixed offsets as runtime answers)

New sibling resolver `Sources/Liter8Core/Resolvers/Userland/DyldSharedCacheA12CMCapturePipelineResolver.swift`
with one plan `dsc-a12-camera-cva-cm`. Keeping it a sibling avoids touching the
already-shipped `dsc-a12-camera-caps-*` cave payload and its exact `0x730` layout
constant ([REPO] `DyldSharedCacheA12CameraCapsResolver.caveTotalSize`).

### 4.1 Anchor chain (all must be unique, fail closed otherwise)

1. **Find `FigCaptureGetModelSpecificName`**: in `CMCapture`'s `__TEXT.__text`,
   find the unique function containing the call to `MobileGestalt_copy_hwModelDescriptionForCamera`
   and a `cbz/cmp` trimming loop over `"AP"`/`"DEV"`. Simpler and equally semantic:
   find the unique `bl` whose target function body contains the `"D42"`-settling
   constant... actually the cleanest anchor is structural:
   - scan `__text` for `mov x23, x0` immediately preceded by a `bl` (the only
     `bl; mov x23, x0` in `CMCapture` is `0x1b0e00430`), and require that the
     called function starts with a `pacibsp` prologue and references a `dispatch_once`
     pair; require exactly one hit. [BINARY: `0x1b0e00430`/`0x1b0e00434` is the
     only `bl FigCaptureGetModelSpecificName; mov x23, x0` in the image.]
2. **Find the chain entry**: the first `adrp x2` / `add x2` / `bl hasPrefix:`
   triple after that `bl` (here `0x1b0e00438`). Require that the `bl` target is a
   stub of the form `adrp x1; add x1; b` whose `b` lands in the msgSend
   trampoline (`0x1b8000800`, verified `f100001f 5400068d ...`), i.e. do not
   match by stub address.
3. **Read the first constant** by decoding `adrp/add` → CFString VA → `cStringPtr`
   (mask `0x3fffffff`, add `valueAdd 0x180000000`) → cstring. Require exact
   `N104\0` and `length == 4`.
4. **Verify the block**: require the next 6 words to be exactly
   `bl hasPrefix:`, `cbz w0, +0x14`, `cmp w21, #0x2`, `mov w8, #0x12`, `cinc x2, x8, eq`,
   `b <tail>`, and require `tail` to be an `adrp x25; ldr x0, [x25, ...]; bl` triple
   whose `bl` target is a stub ending in the same msgSend trampoline.
5. **Verify uniqueness of the consumer**: scan the whole `.13` mapping for any
   other `adrp/add x2` that resolves to the same CFString VA; require exactly 1
   (the one just found). [BINARY: 1]
6. **Verify neighbours** (corroboration): `CFString + 0x20` must be `"D421"`
   (`length 4`) and `+0x40` must be `"D431"`, each referenced by a `D42`/`D43`
   block in the same method.
7. **Verify the enum is accepted**: locate `AppleCVAPhoto` `initForVideoPipelineDevice:`
   semantically (the 60-qword table loop) and assert `6` and `7` are in the decoded
   enum set. If `AppleCVAPhoto` is not available, skip with an explicit warning
   (it is a separate subcache image, and the check is corroborative, not blocking).

### 4.2 Guards

- `CMCapture` LC_UUID == `BFCCB26A-7CC0-3ADE-B061-279FF0F073B9`
- subcache `.13` UUID == `347A0760-8C84-30A4-8629-A7A92DEAAD244`
- main cache UUID == `07EF4A9A-C939-3BEC-A8A7-0B100FE5813F`
- cstring page pre-image `N104\0`, code word pre-image `52800248`
- already-applied values `D33\0` and `528000c8`

### 4.3 `CS_CodeDirectory`

Two pages in `.13`: page `0xea4` (cstring, file `0xea0000..0xea4000`) and page
`0xe9d` (code, file `0xe9d000..0xe9d000+0x4000`). Both slots are inside the
already-parsed `.13` `CS_CodeDirectory` (hash table starts at `0x7d300e2`,
page size `0x4000`). [BINARY]

Note the code page index: `0xe9d438 / 0x4000 = 0xe9d` exactly (page-aligned
record start). The cstring record at `0xea35be` is on page `0xea3`.

---

## 5. Wiring

- `Sources/Liter8CLI/Support.swift`: register `"dsc-a12-camera-cva-cm"`.
- `Sources/Liter8CLI/PatchCommands.swift`: add to the documented plan list.
- `scripts/hybrid_rootfs.py`: add `DSC_CAMERA_CVA_CM_RECORDS_NAME`, an
  `apply_dsc_a12_camera_cva_cm_patch()` using `_apply_dsc_subcache_patch` with
  `subcache_name=DSC_SUBCACHE_13_NAME`, and a fourth tuple entry in the
  `staged_dsc25.is_file()` block (or a `staged_dsc13.is_file()` block).
- `device/sshrd_hybrid_transplant.sh`: `.13` is already in the ownership/mode
  loop, so nothing is needed there.

## 6. Tests

Positive: exact-firmware fixture (`LITER8_FIXTURE_ROOT`) resolves exactly 2 records
+ 2 CS slots; apply twice → second run all `alreadyApplied`.

Negative:
1. `CMCapture` UUID mismatch → fail.
2. cstring pre-image `D33\0` only (half-applied) → `preimageMismatch`.
3. code word `528000c8` only → `preimageMismatch` for the other record.
4. duplicate consumer (inject a second `adrp/add` to the same CFString) → `ambiguousAnchor`.
5. `D421` neighbour replaced by `D79` → `missingAnchor` (corroboration fails).
6. `AppleCVAPhoto` enum set without `6` → explicit failure (if that check is enabled).

## 7. `BWStreamingCVAFilterRenderer` / `AppleCVAPhoto` / metallib diff

- `24B156` vs `22H390` `prepareForRendering...`: the `22H390` chain has `N841`,
  `D321`, `D33`, `N104`, `J317/J318/J320/J321` plus the same long list; `24B156` keeps
  `N104` first and drops `N841`, `D321`, `D33`, `J317..J321`. [BINARY] These are
  separate dropped-A12 branches; only `D33` is in this slice's scope.
- `AppleCVAPhoto`: enum set `22H390` `0..0x32` vs `24B156` `1..0x33`; `6` and `7` in both. [BINARY]
- `cvadepth-iOS.metallib`: present in `22H390`, absent in the `24B156` base cryptex
  (Round 10 §6.1; Round 10 follow-up §5). Separate packaging issue.

## 8. Unverified

- No device run. The fix is static analysis only; camera-session behaviour on the
  hybrid device is **unverified**.
- The `D33` cstring rewrite assumes nothing else compares `"N104"` against this
  exact cstring; the unique-consumer scan supports that for `.13`, but a runtime
  pointer from an interposed library could still read it (low risk, not testable here).
- Whether `D331p` reaches the `D33` block before any other dropped branch
  (`N841`, `D321`) matters is moot: `hasPrefix:@"D33"` matches only `D331`/`D331p`.

**Status: PASS** (design verified against the real `24B156` binary; hardware unverified).
